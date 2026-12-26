//! Envelope encryption vault (`Root KEK` -> `DEK` -> `Asset Account Secret`) with AAD ciphertext-transplant protection.
//!
//! Full `ChaCha20-Poly1305` implementation lands in Step 3 of the MVP plan.

use uuid::Uuid;

/// Construct deterministic Additional Authenticated Data (AAD) binding a secret ciphertext to its exact account row.
#[must_use]
pub fn account_secret_aad(asset_account_id: Uuid) -> [u8; 16] {
    *asset_account_id.as_bytes()
}
