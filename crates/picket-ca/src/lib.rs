//! Built-in SSH User/Host CA and X.509 internal mTLS CA issuing short-lived ephemeral certificates.

pub mod ssh_ca;
pub mod x509_ca;

pub use ssh_ca::{
    DEFAULT_SSH_CERT_TTL_SECS, EphemeralSshCertParams, EphemeralSshCredential, IssuedClientSshCert,
    SshCaService,
};
pub use x509_ca::{
    DEFAULT_AGENT_CERT_TTL_DAYS, InternalX509Ca, IssuedAgentCert, IssuedServerCert, X509CaService,
    pem_cert_sha256_hex,
};
