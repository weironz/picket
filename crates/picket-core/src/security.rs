use std::fmt;

use secrecy::{ExposeSecret, SecretBox, SecretString};
use zeroize::Zeroize;

use crate::AppError;

/// 32-byte Root Key Encryption Key (KEK) automatically zeroized on drop and redacted in logs.
pub struct MasterKey(SecretBox<[u8; 32]>);

impl MasterKey {
    /// Parse a 64-character hexadecimal master key string and verify minimal entropy (reject trivial keys).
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

        // Reject all-identical byte keys (e.g. placeholder all-zeros from .env.example).
        if raw.iter().all(|&b| b == raw[0]) {
            raw.zeroize();
            return Err(AppError::Config(
                "PICKET_MASTER_KEY has zero entropy (all bytes identical); generate with `openssl rand -hex 32`"
                    .into(),
            ));
        }

        let boxed = SecretBox::new(Box::new(raw));
        raw.zeroize();
        Ok(Self(boxed))
    }

    /// Construct directly from raw 32 bytes (used in tests and key generation).
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let boxed = SecretBox::new(Box::new(bytes));
        bytes.zeroize();
        Self(boxed)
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

impl fmt::Display for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Redacted, zeroize-on-drop wrapper for plaintext credentials (passwords, SSH keys, TOTP seeds).
#[derive(Clone)]
pub struct PlainSecret(SecretString);

impl PlainSecret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(SecretString::from(value))
    }

    #[must_use]
    pub fn expose_str(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for PlainSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlainSecret([REDACTED])")
    }
}

impl fmt::Display for PlainSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_redacts_debug_display_and_parses_hex() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let key = MasterKey::from_hex(hex).expect("valid 64-char hex should parse");
        assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
        assert_eq!(format!("{key}"), "[REDACTED]");
        assert_eq!(key.expose_bytes()[0], 0x01);
        assert_eq!(key.expose_bytes()[31], 0xef);
    }

    #[test]
    fn master_key_rejects_short_and_zero_entropy_keys() {
        assert!(MasterKey::from_hex("deadbeef").is_err());
        assert!(MasterKey::from_hex(&"00".repeat(32)).is_err());
        assert!(MasterKey::from_hex(&"ff".repeat(32)).is_err());
    }

    #[test]
    fn plain_secret_redacts_output() {
        let secret = PlainSecret::new("super-secret-password".to_string());
        assert_eq!(format!("{secret:?}"), "PlainSecret([REDACTED])");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose_str(), "super-secret-password");
    }
}
