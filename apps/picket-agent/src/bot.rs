//! Machine ID (`picket-agent bot` / Teleport `tbot` parity) continuous short-lived certificate renewal.
//!
//! Generates or reuses a local Ed25519 SSH keypair (`identity_ed25519` + `.pub`), calls
//! `POST /api/v1/bots/renew` with the bot's Bearer token, and atomically writes (`tmp -> rename`,
//! `0600` on Unix) short-lived OpenSSH User Certificates and X.509 mTLS workload certificates.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use picket_api_types::{RenewBotCredentialsRequest, RenewBotCredentialsResponse};
use picket_core::AppError;
use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use tokio::sync::watch;
use tracing::{info, warn};
use uuid::Uuid;

/// Perform a single Machine ID credential renewal cycle and atomically write all cert artifacts into `out_dir`.
pub async fn renew_bot_once(
    server: &str,
    token: &str,
    out_dir: &Path,
    extra_sans: &[String],
) -> Result<RenewBotCredentialsResponse, AppError> {
    fs::create_dir_all(out_dir).map_err(|e| {
        AppError::Storage(format!(
            "failed to create bot output directory '{}': {e}",
            out_dir.display()
        ))
    })?;

    let ssh_public_key = load_or_generate_ed25519_keypair(out_dir)?;

    let server_base = server.trim().trim_end_matches('/');
    let url = format!("{server_base}/api/v1/bots/renew");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))?;

    let resp = client
        .post(&url)
        .bearer_auth(token.trim())
        .json(&RenewBotCredentialsRequest {
            ssh_public_key,
            tls_sans: extra_sans.to_vec(),
        })
        .send()
        .await
        .map_err(|e| AppError::Protocol(format!("failed to contact '{url}': {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(AppError::Unauthorized(format!(
                "bot credential renewal rejected ({status}): {body}"
            )));
        }
        return Err(AppError::Protocol(format!(
            "bot credential renewal failed ({status}): {body}"
        )));
    }

    let renewed: RenewBotCredentialsResponse = resp
        .json()
        .await
        .map_err(|e| AppError::Protocol(format!("invalid bot renew response JSON: {e}")))?;

    write_atomic_0600(
        &out_dir.join("identity_ed25519-cert.pub"),
        format!("{}\n", renewed.ssh_certificate.trim()).as_bytes(),
    )?;
    write_atomic_0600(
        &out_dir.join("ssh_ca.pub"),
        format!("{}\n", renewed.ssh_ca_public_key.trim()).as_bytes(),
    )?;
    write_atomic_0600(&out_dir.join("tls.crt"), renewed.tls_cert_pem.as_bytes())?;
    write_atomic_0600(&out_dir.join("tls.key"), renewed.tls_key_pem.as_bytes())?;
    write_atomic_0600(&out_dir.join("ca.crt"), renewed.ca_cert_pem.as_bytes())?;

    Ok(renewed)
}

/// Continuously renew short-lived bot credentials on `interval_secs` until `shutdown_rx` becomes `true`.
pub async fn run_bot_loop(
    server: &str,
    token: &str,
    out_dir: &Path,
    interval_secs: u64,
    extra_sans: &[String],
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), AppError> {
    let normal_interval = Duration::from_secs(interval_secs.max(30));
    let mut retry_backoff = Duration::from_secs(5);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let wait_duration = match renew_bot_once(server, token, out_dir, extra_sans).await {
            Ok(renewed) => {
                retry_backoff = Duration::from_secs(5);
                info!(
                    bot = %renewed.bot_name,
                    principal = %renewed.principal,
                    expires_at = %renewed.expires_at,
                    out_dir = %out_dir.display(),
                    next_renewal_secs = normal_interval.as_secs(),
                    "renewed short-lived Machine ID SSH + X.509 certificates"
                );
                normal_interval
            }
            Err(err) => {
                warn!(
                    error = %err,
                    retry_in_secs = retry_backoff.as_secs(),
                    "Machine ID renewal failed; will retry"
                );
                let current = retry_backoff;
                retry_backoff = (retry_backoff * 2).min(Duration::from_secs(300));
                current
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(wait_duration) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Load an existing `<out_dir>/identity_ed25519` keypair or generate a fresh pure-Rust Ed25519 keypair.
pub fn load_or_generate_ed25519_keypair(out_dir: &Path) -> Result<String, AppError> {
    let priv_path = out_dir.join("identity_ed25519");
    let pub_path = out_dir.join("identity_ed25519.pub");

    let priv_key = if priv_path.exists() {
        let raw = fs::read_to_string(&priv_path).map_err(|e| {
            AppError::Storage(format!(
                "failed to read existing bot key '{}': {e}",
                priv_path.display()
            ))
        })?;
        PrivateKey::from_openssh(raw).map_err(|e| {
            AppError::Crypto(format!(
                "invalid OpenSSH private key '{}': {e}",
                priv_path.display()
            ))
        })?
    } else {
        let mut rng = rand::rng();
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| {
            AppError::Crypto(format!("failed to generate Ed25519 bot keypair: {e}"))
        })?;
        let pem = key.to_openssh(LineEnding::LF).map_err(|e| {
            AppError::Crypto(format!("failed to encode Ed25519 bot private key: {e}"))
        })?;
        write_atomic_0600(&priv_path, pem.as_bytes())?;
        key
    };

    let pub_openssh = priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| AppError::Crypto(format!("failed to encode Ed25519 bot public key: {e}")))?;
    if !pub_path.exists() {
        write_atomic_0600(&pub_path, format!("{pub_openssh}\n").as_bytes())?;
    }
    Ok(pub_openssh)
}

/// Atomically write a credential file via sibling temp file + `0600` permissions + `rename`.
pub fn write_atomic_0600(target: &Path, data: &[u8]) -> Result<(), AppError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cred");
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.{}.tmp", Uuid::now_v7().simple()));

    fs::write(&tmp_path, data).map_err(|e| {
        AppError::Storage(format!(
            "failed to write temp file '{}': {e}",
            tmp_path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AppError::Storage(format!(
                "failed to chmod 0600 '{}': {e}",
                tmp_path.display()
            )));
        }
    }

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        AppError::Storage(format!(
            "failed to atomically replace '{}': {e}",
            target.display()
        ))
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_reuses_ed25519_keypair_with_0600_permissions() {
        let dir = std::env::temp_dir().join(format!("picket-bot-unit-{}", Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).expect("mkdir");

        let pub1 = load_or_generate_ed25519_keypair(&dir).expect("generate keypair");
        assert!(pub1.starts_with("ssh-ed25519 "));
        assert!(dir.join("identity_ed25519").exists());
        assert!(dir.join("identity_ed25519.pub").exists());

        // Second call must reuse the exact same keypair
        let pub2 = load_or_generate_ed25519_keypair(&dir).expect("reuse keypair");
        assert_eq!(pub1, pub2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("identity_ed25519"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
