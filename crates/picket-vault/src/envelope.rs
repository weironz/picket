use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use picket_core::AppError;
use zeroize::Zeroize;

pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Encrypt plaintext bytes with ChaCha20-Poly1305 binding `aad` into the authentication tag.
pub fn seal_with_key(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AppError::Crypto("ChaCha20-Poly1305 encryption failed".into()))?;

    Ok((ciphertext, nonce_bytes.to_vec()))
}

/// Decrypt ciphertext bytes with ChaCha20-Poly1305 verifying the AEAD tag against `aad`.
pub fn open_with_key(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    nonce_bytes: &[u8],
) -> Result<Vec<u8>, AppError> {
    if nonce_bytes.len() != NONCE_LEN {
        return Err(AppError::Crypto(format!(
            "invalid nonce length: expected {NONCE_LEN}, got {}",
            nonce_bytes.len()
        )));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            AppError::Crypto("AEAD decryption failed: authentication tag or AAD mismatch".into())
        })
}

/// Generate a fresh random 32-byte Data Encryption Key (DEK).
#[must_use]
pub fn generate_random_dek() -> [u8; KEY_LEN] {
    let mut dek = [0u8; KEY_LEN];
    rand::fill(&mut dek);
    dek
}

/// Helper to securely wipe a raw byte vector in place.
pub fn wipe_vec(buf: &mut Vec<u8>) {
    buf.zeroize();
}
