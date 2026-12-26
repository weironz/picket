use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use picket_core::AppError;

/// OWASP-recommended Argon2id parameters: m = 19456 KiB (19 MiB), t = 2, p = 1.
fn owasp_argon2id() -> Result<Argon2<'static>, AppError> {
    let params = Params::new(19_456, 2, 1, None)
        .map_err(|e| AppError::Crypto(format!("invalid Argon2id parameters: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hash a plaintext password with OWASP Argon2id and a fresh 16-byte random salt.
pub fn hash_password(plaintext: &str) -> Result<String, AppError> {
    if plaintext.len() < 8 {
        return Err(AppError::BadRequest(
            "password must be at least 8 characters long".into(),
        ));
    }
    let mut salt_bytes = [0u8; 16];
    rand::fill(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| AppError::Crypto(format!("failed to encode Argon2 salt: {e}")))?;
    let argon2 = owasp_argon2id()?;
    argon2
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::Crypto(format!("Argon2id hashing failed: {e}")))
}

/// Verify a plaintext password against an encoded PHC Argon2id hash string.
pub fn verify_password(plaintext: &str, encoded_hash: &str) -> Result<bool, AppError> {
    let parsed = PasswordHash::new(encoded_hash)
        .map_err(|e| AppError::Crypto(format!("invalid stored password hash: {e}")))?;
    let argon2 = owasp_argon2id()?;
    Ok(argon2
        .verify_password(plaintext.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_hash_and_verify_roundtrip() {
        let hash = hash_password("PicketStrong#2026").expect("hash should succeed");
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_password("PicketStrong#2026", &hash).expect("verify ok"));
        assert!(!verify_password("wrong-password", &hash).expect("verify ok"));
    }
}
