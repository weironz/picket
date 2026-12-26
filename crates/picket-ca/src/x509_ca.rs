use picket_core::AppError;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

/// Self-signed internal X.509 mTLS root CA certificate and key (foundation for Phase 2 Agent/K8s mTLS).
#[derive(Debug, Clone)]
pub struct InternalX509Ca {
    pub cert_pem: String,
    pub key_pem: String,
}

impl InternalX509Ca {
    /// Generate a fresh Ed25519 internal X.509 Root CA using pure-Rust `rcgen`.
    pub fn generate(common_name: &str) -> Result<Self, AppError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Picket Zero-Trust PAM");

        let key_pair = KeyPair::generate()
            .map_err(|e| AppError::Crypto(format!("failed to generate X.509 CA keypair: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| AppError::Crypto(format!("failed to self-sign X.509 CA cert: {e}")))?;

        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
        })
    }
}
