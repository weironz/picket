use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use picket_core::{AppError, new_id_v7};
use picket_db::{CaKeypairRow, PgPool};
use picket_vault::VaultService;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroize;

const CA_TYPE_X509_INTERNAL: &str = "x509_internal";
const DEFAULT_ROOT_CA_CN: &str = "Picket Internal mTLS Root CA";

/// Default agent mTLS certificate lifetime (30 days).
pub const DEFAULT_AGENT_CERT_TTL_DAYS: u32 = 30;

/// Self-signed internal X.509 mTLS root CA certificate and key.
#[derive(Debug, Clone)]
pub struct InternalX509Ca {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
}

fn root_ca_params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Picket Zero-Trust PAM");
    params
}

impl InternalX509Ca {
    /// Generate a fresh internal X.509 Root CA using pure-Rust `rcgen`.
    pub fn generate(common_name: &str) -> Result<Self, AppError> {
        let params = root_ca_params(common_name);

        let key_pair = KeyPair::generate()
            .map_err(|e| AppError::Crypto(format!("failed to generate X.509 CA keypair: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| AppError::Crypto(format!("failed to self-sign X.509 CA cert: {e}")))?;
        let fingerprint_sha256 = sha256_hex(cert.der().as_ref());

        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
            fingerprint_sha256,
        })
    }
}

/// Issued agent client certificate bundle signed by `X509CaService`.
#[derive(Debug, Clone)]
pub struct IssuedAgentCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub fingerprint_sha256: String,
    pub spiffe_uri: String,
    pub expires_at: DateTime<Utc>,
}

/// Issued TLS server certificate bundle signed by `X509CaService` (for HTTPS / PostgreSQL TLS).
#[derive(Debug, Clone)]
pub struct IssuedServerCert {
    pub cert_chain_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub fingerprint_sha256: String,
    pub expires_at: DateTime<Utc>,
}

struct LoadedX509Root {
    cert_pem: String,
    key_pem: String,
    fingerprint_sha256: String,
}

/// Persistent Vault-sealed Internal X.509 mTLS Certificate Authority.
#[derive(Clone)]
pub struct X509CaService {
    root: Arc<RwLock<LoadedX509Root>>,
}

impl X509CaService {
    /// Load active `x509_internal` Root CA from PostgreSQL or generate and seal a new one on first boot.
    pub async fn init(pool: &PgPool, vault: &VaultService) -> Result<Self, AppError> {
        let existing = sqlx::query_as::<_, CaKeypairRow>(
            "SELECT * FROM ca_keypairs WHERE ca_type = $1 AND is_active = TRUE \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(CA_TYPE_X509_INTERNAL)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to query x509_internal CA: {e}")))?;

        let aad = x509_ca_aad();
        if let Some(row) = existing {
            let mut key_bytes = vault
                .open_bytes(row.dek_id, &aad, &row.encrypted_private_key, &row.nonce)
                .await?;
            let key_pem = String::from_utf8(key_bytes.clone()).map_err(|e| {
                key_bytes.zeroize();
                AppError::Crypto(format!("decrypted X.509 CA private key is not UTF-8: {e}"))
            })?;
            key_bytes.zeroize();

            // Validate the persisted CA keypair parses cleanly.
            let _ = KeyPair::from_pem(&key_pem).map_err(|e| {
                AppError::Crypto(format!("failed to parse persisted X.509 CA keypair: {e}"))
            })?;

            let fingerprint_sha256 = pem_cert_sha256_hex(&row.public_key)?;
            return Ok(Self {
                root: Arc::new(RwLock::new(LoadedX509Root {
                    cert_pem: row.public_key,
                    key_pem,
                    fingerprint_sha256,
                })),
            });
        }

        let generated = InternalX509Ca::generate(DEFAULT_ROOT_CA_CN)?;
        let mut key_pem_for_seal = generated.key_pem.clone();
        let sealed = vault.seal_bytes(&aad, key_pem_for_seal.as_bytes()).await?;
        key_pem_for_seal.zeroize();

        let id = new_id_v7();
        sqlx::query(
            "INSERT INTO ca_keypairs \
             (id, ca_type, public_key, encrypted_private_key, nonce, dek_id, is_active) \
             VALUES ($1, $2, $3, $4, $5, $6, TRUE)",
        )
        .bind(id)
        .bind(CA_TYPE_X509_INTERNAL)
        .bind(&generated.cert_pem)
        .bind(sealed.ciphertext)
        .bind(sealed.nonce)
        .bind(sealed.dek_id)
        .execute(pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to persist x509_internal CA: {e}")))?;

        Ok(Self {
            root: Arc::new(RwLock::new(LoadedX509Root {
                cert_pem: generated.cert_pem,
                key_pem: generated.key_pem,
                fingerprint_sha256: generated.fingerprint_sha256,
            })),
        })
    }

    /// Return the internal Root CA certificate in PEM format.
    pub async fn root_ca_cert_pem(&self) -> String {
        self.root.read().await.cert_pem.clone()
    }

    /// Return the lowercase hex SHA-256 fingerprint of the Root CA DER bytes.
    pub async fn root_ca_fingerprint_sha256(&self) -> String {
        self.root.read().await.fingerprint_sha256.clone()
    }

    /// Issue a signed X.509 client certificate bound to a specific `picket-agent` identity.
    pub async fn issue_agent_cert(
        &self,
        agent_id: Uuid,
        agent_name: &str,
        ttl_days: u32,
    ) -> Result<IssuedAgentCert, AppError> {
        let ttl_days = ttl_days.clamp(1, 365);
        let now = Utc::now();
        let expires_at = now + Duration::days(i64::from(ttl_days));
        let spiffe_uri = format!("spiffe://picket.local/agent/{agent_id}");
        let dns_san = format!("{agent_id}.agent.picket.local");

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, agent_name);
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Picket Edge Agent");
        params.subject_alt_names = vec![
            SanType::URI(
                spiffe_uri
                    .clone()
                    .try_into()
                    .map_err(|e| AppError::Crypto(format!("invalid agent SPIFFE URI SAN: {e}")))?,
            ),
            SanType::DnsName(
                dns_san
                    .try_into()
                    .map_err(|e| AppError::Crypto(format!("invalid agent DNS SAN: {e}")))?,
            ),
        ];

        let leaf_key = KeyPair::generate().map_err(|e| {
            AppError::Crypto(format!("failed to generate agent X.509 keypair: {e}"))
        })?;

        let (ca_cert_pem, ca_key_pem) = {
            let guard = self.root.read().await;
            (guard.cert_pem.clone(), guard.key_pem.clone())
        };
        let ca_key_pair = KeyPair::from_pem(&ca_key_pem)
            .map_err(|e| AppError::Crypto(format!("failed to parse X.509 CA keypair: {e}")))?;
        let issuer = Issuer::new(root_ca_params(DEFAULT_ROOT_CA_CN), ca_key_pair);

        let leaf_cert = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| AppError::Crypto(format!("failed to sign agent certificate: {e}")))?;
        let fingerprint_sha256 = sha256_hex(leaf_cert.der().as_ref());

        Ok(IssuedAgentCert {
            cert_pem: leaf_cert.pem(),
            key_pem: leaf_key.serialize_pem(),
            ca_cert_pem,
            fingerprint_sha256,
            spiffe_uri,
            expires_at,
        })
    }

    /// Issue a signed X.509 TLS server certificate with IP and DNS SANs for Picket HTTPS / PG TLS.
    pub async fn issue_server_cert(
        &self,
        sans: &[String],
        ttl_days: u32,
    ) -> Result<IssuedServerCert, AppError> {
        let ttl_days = ttl_days.clamp(1, 825);
        let expires_at = Utc::now() + Duration::days(i64::from(ttl_days));

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cn = sans
            .first()
            .cloned()
            .unwrap_or_else(|| "picket.local".to_owned());
        params.distinguished_name.push(DnType::CommonName, cn);
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Picket Zero-Trust PAM");

        let mut san_entries = Vec::new();
        for raw in sans {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                san_entries.push(SanType::IpAddress(ip));
            } else if let Ok(dns) = trimmed.to_owned().try_into() {
                san_entries.push(SanType::DnsName(dns));
            }
        }
        if san_entries.is_empty()
            && let Ok(dns) = "localhost".to_owned().try_into()
        {
            san_entries.push(SanType::DnsName(dns));
        }
        params.subject_alt_names = san_entries;

        let leaf_key = KeyPair::generate()
            .map_err(|e| AppError::Crypto(format!("failed to generate server TLS keypair: {e}")))?;
        let (ca_cert_pem, ca_key_pem) = {
            let guard = self.root.read().await;
            (guard.cert_pem.clone(), guard.key_pem.clone())
        };
        let ca_key_pair = KeyPair::from_pem(&ca_key_pem)
            .map_err(|e| AppError::Crypto(format!("failed to parse X.509 CA keypair: {e}")))?;
        let issuer = Issuer::new(root_ca_params(DEFAULT_ROOT_CA_CN), ca_key_pair);

        let leaf_cert = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| AppError::Crypto(format!("failed to sign server TLS certificate: {e}")))?;
        let fingerprint_sha256 = sha256_hex(leaf_cert.der().as_ref());
        let cert_chain_pem = format!("{}\n{ca_cert_pem}", leaf_cert.pem());

        Ok(IssuedServerCert {
            cert_chain_pem,
            key_pem: leaf_key.serialize_pem(),
            ca_cert_pem,
            fingerprint_sha256,
            expires_at,
        })
    }
}

fn x509_ca_aad() -> Vec<u8> {
    format!("picket-ca:{CA_TYPE_X509_INTERNAL}").into_bytes()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Extract DER payload from a single PEM certificate block and compute its lowercase SHA-256 hex digest.
pub fn pem_cert_sha256_hex(cert_pem: &str) -> Result<String, AppError> {
    let b64: String = cert_pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    let der = decode_base64_standard(&b64)?;
    Ok(sha256_hex(&der))
}

fn decode_base64_standard(input: &str) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(AppError::Crypto("invalid PEM base64 length".to_owned()));
    }
    let (chunks, _) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(AppError::Crypto("invalid PEM base64 character".to_owned())),
                };
            }
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}
