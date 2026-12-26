//! Built-in SSH User/Host CA and X.509 internal mTLS CA issuing short-lived ephemeral certificates.
//!
//! Full certificate signing implementation lands in Step 3 of the MVP plan.

use uuid::Uuid;

/// Default short-lived OpenSSH user certificate validity window (5 minutes).
pub const DEFAULT_SSH_CERT_TTL_SECS: u64 = 300;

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
