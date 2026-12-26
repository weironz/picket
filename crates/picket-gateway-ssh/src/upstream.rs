use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_ca::{DEFAULT_SSH_CERT_TTL_SECS, EphemeralSshCertParams, SshCaService};
use picket_core::AppError;
use picket_db::{AssetAccountRow, AssetRow, PicketRepo};
use picket_tunnel::AgentTunnelRegistry;
use picket_vault::VaultService;
use russh::client::{self, AuthResult};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use tracing::{info, warn};
use uuid::Uuid;

pub struct HostKeyVerifier {
    expected_fingerprint: Option<String>,
    observed_fingerprint: Arc<Mutex<Option<String>>>,
}

impl client::Handler for HostKeyVerifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = server_public_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        if let Ok(mut guard) = self.observed_fingerprint.lock() {
            *guard = Some(fp.clone());
        }

        match &self.expected_fingerprint {
            Some(expected) if !expected.is_empty() => {
                if expected == &fp {
                    Ok(true)
                } else {
                    warn!(expected = %expected, actual = %fp, "upstream SSH host key fingerprint mismatch (possible MITM)");
                    Ok(false)
                }
            }
            // TOFU (Trust On First Use): record fingerprint after handshake
            _ => Ok(true),
        }
    }
}

/// Shared upstream connector supporting dual-track authentication and transparent reverse-tunnel routing:
/// 1. Zero-Trust `ssh_ca`: 5-minute ephemeral OpenSSH User Certificate (zero static secrets)
/// 2. Legacy `vault`: Envelope-decrypted password or SSH private key (zeroized immediately after handshake)
/// 3. Reverse Tunnel: when `asset.agent_id` is set, dials through `AgentTunnelRegistry` (zero inbound ports)
#[derive(Clone)]
pub struct UpstreamConnector {
    repo: PicketRepo,
    vault: VaultService,
    ssh_ca: SshCaService,
    tunnel_registry: AgentTunnelRegistry,
}

impl UpstreamConnector {
    #[must_use]
    pub fn new(repo: PicketRepo, vault: VaultService, ssh_ca: SshCaService) -> Self {
        Self {
            repo,
            vault,
            ssh_ca,
            tunnel_registry: AgentTunnelRegistry::new(),
        }
    }

    #[must_use]
    pub fn with_tunnel_registry(mut self, tunnel_registry: AgentTunnelRegistry) -> Self {
        self.tunnel_registry = tunnel_registry;
        self
    }

    /// Connect and authenticate to a managed SSH asset account (direct TCP or via `picket-agent` reverse tunnel).
    pub async fn connect_and_authenticate(
        &self,
        session_id: Uuid,
        actor_username: &str,
        asset: &AssetRow,
        account: &AssetAccountRow,
        permit_port_forwarding: bool,
    ) -> Result<client::Handle<HostKeyVerifier>, AppError> {
        let mut cfg = client::Config::default();
        cfg.inactivity_timeout = Some(Duration::from_secs(3600));
        cfg.keepalive_interval = Some(Duration::from_secs(30));
        let cfg = Arc::new(cfg);

        let observed_fp = Arc::new(Mutex::new(None));
        let verifier = HostKeyVerifier {
            expected_fingerprint: asset.host_key_fingerprint.clone(),
            observed_fingerprint: observed_fp.clone(),
        };

        let port = u16::try_from(asset.port)
            .map_err(|_| AppError::Config(format!("invalid asset port: {}", asset.port)))?;
        let mut handle = if let Some(agent_id) = asset.agent_id {
            let tunnel_stream = self
                .tunnel_registry
                .open_tcp_stream(agent_id, &asset.host, port, session_id)
                .await?;
            info!(
                %session_id,
                %agent_id,
                asset = %asset.name,
                target = %format!("{}:{}", asset.host, port),
                "opened reverse-tunnel stream for upstream SSH"
            );
            client::connect_stream(cfg, tunnel_stream, verifier)
                .await
                .map_err(|e| {
                    AppError::Protocol(format!(
                        "failed to handshake upstream SSH {}:{} over agent {agent_id}: {e}",
                        asset.host, port
                    ))
                })?
        } else {
            client::connect(cfg, (asset.host.as_str(), port), verifier)
                .await
                .map_err(|e| {
                    AppError::Protocol(format!(
                        "failed to connect to upstream SSH {}:{}: {e}",
                        asset.host, port
                    ))
                })?
        };

        // Persist TOFU host key fingerprint if none was recorded yet.
        let observed_fp_value = observed_fp.lock().ok().and_then(|guard| guard.clone());
        if asset.host_key_fingerprint.is_none()
            && let Some(fp) = observed_fp_value
        {
            let _ = sqlx::query(
                "UPDATE assets SET host_key_fingerprint = $2, updated_at = NOW() WHERE id = $1 AND host_key_fingerprint IS NULL",
            )
            .bind(asset.id)
            .bind(fp)
            .execute(self.repo.pool())
            .await;
        }

        let auth_result = match asset.auth_mode.as_str() {
            "ssh_ca" => {
                let cred = self
                    .ssh_ca
                    .issue_ephemeral_ssh_cert(&EphemeralSshCertParams {
                        session_id,
                        actor_username: actor_username.to_string(),
                        target_os_principal: account.os_username.clone(),
                        ttl_secs: DEFAULT_SSH_CERT_TTL_SECS,
                        permit_pty: true,
                        permit_port_forwarding,
                    })
                    .await?;
                let res = handle
                    .authenticate_openssh_cert(
                        &account.os_username,
                        PrivateKeyWithHashAlg::new(Arc::new(cred.private_key), None),
                        cred.certificate,
                    )
                    .await
                    .map_err(|e| {
                        AppError::Unauthorized(format!("upstream SSH CA cert auth error: {e}"))
                    })?;
                info!(%session_id, asset = %asset.name, os_user = %account.os_username, "authenticated upstream via ephemeral SSH CA cert");
                res
            }
            "vault" => {
                let (Some(dek_id), Some(ct), Some(nonce)) = (
                    account.dek_id,
                    account.ciphertext.as_deref(),
                    account.nonce.as_deref(),
                ) else {
                    return Err(AppError::Config(format!(
                        "vault asset account '{}@{}' has no stored secret",
                        account.os_username, asset.name
                    )));
                };
                let secret = self
                    .vault
                    .open_account_secret(account.id, dek_id, ct, nonce)
                    .await?;
                let res = match account.secret_type.as_str() {
                    "password" => handle
                        .authenticate_password(&account.os_username, secret.expose_str())
                        .await
                        .map_err(|e| {
                            AppError::Unauthorized(format!("upstream SSH password auth error: {e}"))
                        })?,
                    "ssh_key" => {
                        let key = PrivateKey::from_openssh(secret.expose_str()).map_err(|e| {
                            AppError::Crypto(format!("invalid vaulted SSH private key: {e}"))
                        })?;
                        let hash_alg = handle
                            .best_supported_rsa_hash()
                            .await
                            .ok()
                            .flatten()
                            .flatten();
                        handle
                            .authenticate_publickey(
                                &account.os_username,
                                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                            )
                            .await
                            .map_err(|e| {
                                AppError::Unauthorized(format!(
                                    "upstream SSH publickey auth error: {e}"
                                ))
                            })?
                    }
                    other => {
                        return Err(AppError::Config(format!(
                            "unsupported vault secret_type '{other}' for SSH"
                        )));
                    }
                };
                // Explicitly drop PlainSecret so memory is immediately zeroized.
                drop(secret);
                info!(%session_id, asset = %asset.name, os_user = %account.os_username, "authenticated upstream via Vault credential");
                res
            }
            other => {
                return Err(AppError::Config(format!(
                    "unsupported asset auth_mode '{other}'"
                )));
            }
        };

        if !matches!(auth_result, AuthResult::Success) {
            return Err(AppError::Unauthorized(format!(
                "upstream SSH authentication rejected for '{}@{}'",
                account.os_username, asset.name
            )));
        }

        Ok(handle)
    }
}
