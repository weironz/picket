use picket_api_types::TotpSetupResponse;
use picket_core::AppError;
use picket_vault::{SealedSecret, VaultService};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use uuid::Uuid;
use zeroize::Zeroize;

const TOTP_ISSUER: &str = "Picket";

fn totp_aad(user_id: Uuid) -> Vec<u8> {
    format!("picket-totp:{user_id}").into_bytes()
}

fn build_totp(username: &str, secret: Secret) -> Result<Totp, AppError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some(TOTP_ISSUER))
        .with_account_name(username)
        .build()
        .map_err(|e| AppError::Crypto(format!("failed to construct TOTP instance: {e}")))
}

/// Generate a fresh 160-bit TOTP seed, seal it with `VaultService` (bound to `user_id`),
/// and return both the sealed DB envelope and the Base32 / `otpauth://` setup payload.
pub async fn generate_and_seal_totp(
    vault: &VaultService,
    user_id: Uuid,
    username: &str,
) -> Result<(SealedSecret, TotpSetupResponse), AppError> {
    let mut raw = [0u8; 20];
    rand::fill(&mut raw);
    let secret = Secret::new_stack(raw);
    let base32 = secret.to_base32();

    let totp = build_totp(username, secret)?;
    let otpauth_uri = totp
        .to_url()
        .map_err(|e| AppError::Crypto(format!("failed to build otpauth URI: {e}")))?;

    let aad = totp_aad(user_id);
    let sealed = vault.seal_bytes(&aad, &raw).await?;
    raw.zeroize();

    Ok((
        sealed,
        TotpSetupResponse {
            secret_base32: base32,
            otpauth_uri,
        },
    ))
}

/// Verify a 6-digit TOTP code against a Vault-sealed TOTP seed.
pub async fn verify_sealed_totp(
    vault: &VaultService,
    user_id: Uuid,
    username: &str,
    dek_id: Uuid,
    ciphertext: &[u8],
    nonce: &[u8],
    code: &str,
) -> Result<bool, AppError> {
    let aad = totp_aad(user_id);
    let mut raw = vault.open_bytes(dek_id, &aad, ciphertext, nonce).await?;
    let secret = Secret::new(raw.clone().into_boxed_slice());
    raw.zeroize();

    let totp = build_totp(username, secret)?;
    Ok(totp.check_current(code.trim()).is_some())
}

/// Compute the current valid 6-digit TOTP code for a Base32 secret (useful for deterministic tests).
pub fn current_totp_code(secret_base32: &str, username: &str) -> Result<String, AppError> {
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|e| AppError::Crypto(format!("invalid Base32 TOTP secret: {e}")))?;
    let totp = build_totp(username, secret)?;
    Ok(totp.generate_current().to_string())
}
