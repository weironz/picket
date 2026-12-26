//! Core domain models, configuration, unified error hierarchy, and zeroized secret primitives.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroize;

/// Generate a time-ordered UUID v7 primary key for optimal PostgreSQL B-Tree locality.
#[must_use]
pub fn new_id_v7() -> Uuid {
    Uuid::now_v7()
}

/// Runtime deployment role of a `picket-server` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    All,
    Control,
    Gateway,
    Worker,
}

impl NodeRole {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Control => "control",
            Self::Gateway => "gateway",
            Self::Worker => "worker",
        }
    }
}

impl FromStr for NodeRole {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "control" => Ok(Self::Control),
            "gateway" => Ok(Self::Gateway),
            "worker" => Ok(Self::Worker),
            other => Err(AppError::Config(format!(
                "invalid PICKET_ROLE '{other}': expected one of all, control, gateway, worker"
            ))),
        }
    }
}

/// 32-byte Root Key Encryption Key (KEK) automatically zeroized on drop and redacted in logs.
pub struct MasterKey(SecretBox<[u8; 32]>);

impl MasterKey {
    /// Parse a 64-character hexadecimal master key string.
    pub fn from_hex(hex_str: &str) -> Result<Self, AppError> {
        let trimmed = hex_str.trim();
        if trimmed.len() != 64 {
            return Err(AppError::Config(format!(
                "PICKET_MASTER_KEY must be 64 hex chars (32 bytes), got {} chars",
                trimmed.len()
            )));
        }

        let mut raw = [0u8; 32];
        let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
        for (i, chunk) in pairs.iter().enumerate() {
            let pair = std::str::from_utf8(chunk).map_err(|_| {
                AppError::Config("PICKET_MASTER_KEY contains non-ASCII bytes".into())
            })?;
            raw[i] = u8::from_str_radix(pair, 16).map_err(|_| {
                AppError::Config("PICKET_MASTER_KEY contains invalid hex characters".into())
            })?;
        }

        let boxed = SecretBox::new(Box::new(raw));
        raw.zeroize();
        Ok(Self(boxed))
    }

    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Unified runtime configuration loaded from environment variables.
#[derive(Debug)]
pub struct PicketConfig {
    pub role: NodeRole,
    pub http_bind: SocketAddr,
    pub ssh_bind: SocketAddr,
    pub database_url: Option<String>,
    pub master_key: Option<MasterKey>,
}

impl PicketConfig {
    pub fn from_env() -> Result<Self, AppError> {
        let role = match std::env::var("PICKET_ROLE") {
            Ok(val) => NodeRole::from_str(&val)?,
            Err(_) => NodeRole::All,
        };

        let http_raw = std::env::var("PICKET_HTTP_BIND").unwrap_or_else(|_| "0.0.0.0:8443".into());
        let http_bind = http_raw
            .parse::<SocketAddr>()
            .map_err(|e| AppError::Config(format!("invalid PICKET_HTTP_BIND '{http_raw}': {e}")))?;

        let ssh_raw = std::env::var("PICKET_SSH_BIND").unwrap_or_else(|_| "0.0.0.0:2222".into());
        let ssh_bind = ssh_raw
            .parse::<SocketAddr>()
            .map_err(|e| AppError::Config(format!("invalid PICKET_SSH_BIND '{ssh_raw}': {e}")))?;

        let database_url = std::env::var("DATABASE_URL").ok().filter(|v| !v.is_empty());
        let master_key = match std::env::var("PICKET_MASTER_KEY") {
            Ok(val) if !val.trim().is_empty() => Some(MasterKey::from_hex(&val)?),
            _ => None,
        };

        Ok(Self {
            role,
            http_bind,
            ssh_bind,
            database_url,
            master_key,
        })
    }
}

/// Cluster-wide control events broadcast over PostgreSQL `LISTEN / NOTIFY`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ControlEvent {
    KillSession { session_id: Uuid, reason: String },
    ReloadPolicies { version: i64 },
    ReloadCommandRules,
}

/// Unified domain error hierarchy across Picket subsystems.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("authentication failed: {0}")]
    Unauthorized(String),
    #[error("access denied by policy: {0}")]
    Forbidden(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("internal error: {0}")]
    Internal(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_redacts_debug_and_parses_hex() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let key = MasterKey::from_hex(hex).expect("valid 64-char hex should parse");
        assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
        assert_eq!(key.expose_bytes()[0], 0x01);
        assert_eq!(key.expose_bytes()[31], 0xef);
    }

    #[test]
    fn master_key_rejects_invalid_length() {
        assert!(MasterKey::from_hex("deadbeef").is_err());
    }
}
