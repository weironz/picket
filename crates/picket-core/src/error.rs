use thiserror::Error;

/// Unified domain error hierarchy across Picket subsystems.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("authentication failed: {0}")]
    Unauthorized(String),
    #[error("mfa verification required")]
    MfaRequired,
    #[error("access denied by policy: {0}")]
    Forbidden(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("resource conflict: {0}")]
    Conflict(String),
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("invalid policy: {0}")]
    PolicyInvalid(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("internal error: {0}")]
    Internal(String),
}
