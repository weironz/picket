use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use picket_core::{AppError, new_id_v7};
use picket_db::{CaKeypairRow, PgPool};
use picket_vault::VaultService;
use russh::keys::ssh_key::certificate::{Builder as CertBuilder, CertType};
use russh::keys::ssh_key::{Algorithm, Certificate, LineEnding, PrivateKey};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroize;

/// Default short-lived OpenSSH user certificate validity window (5 minutes).
pub const DEFAULT_SSH_CERT_TTL_SECS: u64 = 300;
const CA_TYPE_SSH_USER: &str = "ssh_user";
const CA_TYPE_SSH_HOST: &str = "ssh_host";

/// Parameters for issuing a single-session ephemeral OpenSSH user certificate.
#[derive(Debug, Clone)]
pub struct EphemeralSshCertParams {
    pub session_id: Uuid,
    pub actor_username: String,
    pub target_os_principal: String,
    pub ttl_secs: u64,
    pub permit_pty: bool,
    pub permit_port_forwarding: bool,
}

/// Ephemeral in-memory SSH private key + CA-signed OpenSSH certificate pair.
///
/// The private key is never persisted and is zeroized when dropped.
pub struct EphemeralSshCredential {
    pub private_key: PrivateKey,
    pub certificate: Certificate,
    pub valid_before_unix: u64,
}

struct LoadedCaKeys {
    user_ca: PrivateKey,
    user_ca_public_openssh: String,
    host_ca: PrivateKey,
    host_ca_public_openssh: String,
}

/// Built-in Zero-Trust SSH Certificate Authority (`ssh_user` + `ssh_host`) backed by `VaultService`.
#[derive(Clone)]
pub struct SshCaService {
    keys: Arc<RwLock<LoadedCaKeys>>,
}

impl SshCaService {
    /// Load active SSH User/Host CA keypairs from PostgreSQL or generate and seal them on first boot.
    pub async fn init(pool: &PgPool, vault: &VaultService) -> Result<Self, AppError> {
        let user_ca = load_or_create_ca_keypair(pool, vault, CA_TYPE_SSH_USER).await?;
        let host_ca = load_or_create_ca_keypair(pool, vault, CA_TYPE_SSH_HOST).await?;

        let user_ca_public_openssh = user_ca
            .public_key()
            .to_openssh()
            .map_err(|e| AppError::Crypto(format!("failed to format SSH user CA pubkey: {e}")))?;
        let host_ca_public_openssh = host_ca
            .public_key()
            .to_openssh()
            .map_err(|e| AppError::Crypto(format!("failed to format SSH host CA pubkey: {e}")))?;

        Ok(Self {
            keys: Arc::new(RwLock::new(LoadedCaKeys {
                user_ca,
                user_ca_public_openssh,
                host_ca,
                host_ca_public_openssh,
            })),
        })
    }

    /// OpenSSH public key line to install in target `/etc/ssh/picket_user_ca.pub`.
    pub async fn user_ca_public_key(&self) -> String {
        self.keys.read().await.user_ca_public_openssh.clone()
    }

    /// OpenSSH public key line for the internal SSH Host CA.
    pub async fn host_ca_public_key(&self) -> String {
        self.keys.read().await.host_ca_public_openssh.clone()
    }

    /// One-line target Linux onboarding command configuring `TrustedUserCAKeys`.
    pub async fn target_install_command(&self) -> String {
        let pubkey = self.user_ca_public_key().await;
        format!(
            "echo '{pubkey}' | sudo tee /etc/ssh/picket_user_ca.pub >/dev/null && \
             grep -q '^TrustedUserCAKeys /etc/ssh/picket_user_ca.pub' /etc/ssh/sshd_config || \
             echo 'TrustedUserCAKeys /etc/ssh/picket_user_ca.pub' | sudo tee -a /etc/ssh/sshd_config >/dev/null && \
             sudo systemctl reload sshd || sudo systemctl reload ssh"
        )
    }

    /// Return the server host keypair for `picket-gateway-ssh` (derived/loaded from internal host CA).
    pub async fn gateway_host_key(&self) -> PrivateKey {
        self.keys.read().await.host_ca.clone()
    }

    /// Generate a fresh in-memory Ed25519 keypair and sign a short-lived OpenSSH User Certificate.
    pub async fn issue_ephemeral_ssh_cert(
        &self,
        params: &EphemeralSshCertParams,
    ) -> Result<EphemeralSshCredential, AppError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| AppError::Internal(format!("system clock error: {e}")))?
            .as_secs();
        let valid_after = now.saturating_sub(30);
        let ttl = params.ttl_secs.max(10);
        let valid_before = now.saturating_add(ttl);
        self.issue_ephemeral_ssh_cert_with_window(params, valid_after, valid_before)
            .await
    }

    /// Sign an ephemeral OpenSSH User Certificate with an explicit Unix validity window `[valid_after, valid_before]`.
    pub async fn issue_ephemeral_ssh_cert_with_window(
        &self,
        params: &EphemeralSshCertParams,
        valid_after: u64,
        valid_before: u64,
    ) -> Result<EphemeralSshCredential, AppError> {
        let ephemeral_private = {
            let mut rng = rand::rng();
            PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| {
                AppError::Crypto(format!("failed to generate ephemeral SSH key: {e}"))
            })?
        };

        let mut nonce = vec![0u8; 32];
        rand::fill(nonce.as_mut_slice());

        let mut serial_bytes = [0u8; 8];
        rand::fill(&mut serial_bytes);
        let serial = u64::from_be_bytes(serial_bytes);

        let key_id = format!(
            "picket:user={}:session={}",
            params.actor_username, params.session_id
        );

        let mut builder = CertBuilder::new(
            nonce,
            ephemeral_private.public_key().key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(|e| AppError::Crypto(format!("failed to initialize SSH cert builder: {e}")))?;

        builder
            .serial(serial)
            .and_then(|b| b.cert_type(CertType::User))
            .and_then(|b| b.key_id(&key_id))
            .and_then(|b| b.valid_principal(&params.target_os_principal))
            .map_err(|e| AppError::Crypto(format!("failed to set SSH cert fields: {e}")))?;

        if params.permit_pty {
            builder
                .extension("permit-pty", "")
                .map_err(|e| AppError::Crypto(format!("failed to set permit-pty: {e}")))?;
        }
        if params.permit_port_forwarding {
            builder
                .extension("permit-port-forwarding", "")
                .map_err(|e| {
                    AppError::Crypto(format!("failed to set permit-port-forwarding: {e}"))
                })?;
        }

        let guard = self.keys.read().await;
        let certificate = builder
            .sign(&guard.user_ca)
            .map_err(|e| AppError::Crypto(format!("failed to sign SSH user certificate: {e}")))?;

        Ok(EphemeralSshCredential {
            private_key: ephemeral_private,
            certificate,
            valid_before_unix: valid_before,
        })
    }

    /// Sign a short-lived client OpenSSH User Certificate for an authenticated Picket user (`tsh login` parity).
    pub async fn issue_client_ssh_cert(
        &self,
        client_public_key_openssh: &str,
        picket_username: &str,
        user_id: Uuid,
        ttl_secs: u64,
    ) -> Result<IssuedClientSshCert, AppError> {
        let parsed_pub = russh::keys::PublicKey::from_openssh(client_public_key_openssh.trim())
            .map_err(|e| AppError::BadRequest(format!("invalid OpenSSH public key: {e}")))?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| AppError::Internal(format!("system clock error: {e}")))?
            .as_secs();
        let ttl = ttl_secs.clamp(60, 86_400);
        let valid_after = now.saturating_sub(30);
        let valid_before = now.saturating_add(ttl);

        let mut nonce = vec![0u8; 32];
        rand::fill(nonce.as_mut_slice());
        let mut serial_bytes = [0u8; 8];
        rand::fill(&mut serial_bytes);
        let serial = u64::from_be_bytes(serial_bytes);

        let key_id = format!("picket-client:user={picket_username}:uid={user_id}");
        let mut builder = CertBuilder::new(
            nonce,
            parsed_pub.key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(|e| AppError::Crypto(format!("failed to init client SSH cert builder: {e}")))?;

        builder
            .serial(serial)
            .and_then(|b| b.cert_type(CertType::User))
            .and_then(|b| b.key_id(&key_id))
            .and_then(|b| b.valid_principal(picket_username))
            .and_then(|b| b.extension("permit-pty", ""))
            .and_then(|b| b.extension("permit-port-forwarding", ""))
            .and_then(|b| b.extension("permit-agent-forwarding", ""))
            .map_err(|e| AppError::Crypto(format!("failed to populate client SSH cert: {e}")))?;

        let guard = self.keys.read().await;
        let cert = builder
            .sign(&guard.user_ca)
            .map_err(|e| AppError::Crypto(format!("failed to sign client SSH cert: {e}")))?;
        let certificate_openssh = cert
            .to_openssh()
            .map_err(|e| AppError::Crypto(format!("failed to encode client SSH cert: {e}")))?;

        Ok(IssuedClientSshCert {
            certificate_openssh,
            principal: picket_username.to_owned(),
            key_id,
            valid_after_unix: valid_after,
            valid_before_unix: valid_before,
            ca_public_key: guard.user_ca_public_openssh.clone(),
        })
    }

    /// Cryptographically verify a client OpenSSH User Certificate presented to `picket-gateway-ssh`.
    pub async fn verify_client_ssh_cert(
        &self,
        cert: &Certificate,
        expected_picket_username: &str,
    ) -> Result<(), AppError> {
        if cert.cert_type() != CertType::User {
            return Err(AppError::Unauthorized(
                "SSH certificate must be a User certificate".into(),
            ));
        }
        if !cert.critical_options().is_empty() {
            return Err(AppError::Unauthorized(
                "unsupported critical options in client SSH certificate".into(),
            ));
        }
        if !cert.key_id().starts_with("picket-client:") {
            return Err(AppError::Unauthorized(
                "SSH certificate was not issued as a Picket client login certificate".into(),
            ));
        }
        if !cert
            .valid_principals()
            .iter()
            .any(|p| p == expected_picket_username)
        {
            return Err(AppError::Unauthorized(format!(
                "SSH certificate principals do not include '{expected_picket_username}'"
            )));
        }

        let ca_fp = {
            let guard = self.keys.read().await;
            guard
                .user_ca
                .public_key()
                .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        };
        cert.validate([&ca_fp]).map_err(|e| {
            AppError::Unauthorized(format!(
                "client SSH certificate signature or validity window failed: {e}"
            ))
        })?;
        Ok(())
    }
}

/// Issued short-lived client OpenSSH User Certificate metadata.
#[derive(Debug, Clone)]
pub struct IssuedClientSshCert {
    pub certificate_openssh: String,
    pub principal: String,
    pub key_id: String,
    pub valid_after_unix: u64,
    pub valid_before_unix: u64,
    pub ca_public_key: String,
}

fn ca_aad(ca_type: &str) -> Vec<u8> {
    format!("picket-ca:{ca_type}").into_bytes()
}

async fn load_or_create_ca_keypair(
    pool: &PgPool,
    vault: &VaultService,
    ca_type: &str,
) -> Result<PrivateKey, AppError> {
    let existing = sqlx::query_as::<_, CaKeypairRow>(
        "SELECT * FROM ca_keypairs WHERE ca_type = $1 AND is_active = TRUE \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(ca_type)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to query ca_keypairs for {ca_type}: {e}")))?;

    let aad = ca_aad(ca_type);
    if let Some(row) = existing {
        let mut pem_bytes = vault
            .open_bytes(row.dek_id, &aad, &row.encrypted_private_key, &row.nonce)
            .await?;
        let key = PrivateKey::from_openssh(&pem_bytes).map_err(|e| {
            pem_bytes.zeroize();
            AppError::Crypto(format!(
                "failed to parse decrypted CA private key ({ca_type}): {e}"
            ))
        })?;
        pem_bytes.zeroize();
        return Ok(key);
    }

    let key = {
        let mut rng = rand::rng();
        PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| {
            AppError::Crypto(format!("failed to generate {ca_type} Ed25519 key: {e}"))
        })?
    };
    let pub_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| AppError::Crypto(format!("failed to encode {ca_type} public key: {e}")))?;
    let mut pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| AppError::Crypto(format!("failed to encode {ca_type} private key: {e}")))?;

    let sealed = vault.seal_bytes(&aad, pem.as_bytes()).await?;
    pem.zeroize();

    let id = new_id_v7();
    sqlx::query(
        "INSERT INTO ca_keypairs \
         (id, ca_type, public_key, encrypted_private_key, nonce, dek_id, is_active) \
         VALUES ($1, $2, $3, $4, $5, $6, TRUE)",
    )
    .bind(id)
    .bind(ca_type)
    .bind(pub_openssh)
    .bind(sealed.ciphertext)
    .bind(sealed.nonce)
    .bind(sealed.dek_id)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to persist {ca_type} CA keypair: {e}")))?;

    Ok(key)
}
