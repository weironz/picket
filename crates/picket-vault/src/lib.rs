//! Envelope encryption vault (`Root KEK` -> `DEK` -> `Asset Account Secret`) with AAD ciphertext-transplant protection.

pub mod envelope;
pub mod external;
pub mod rotation;

pub use external::{
    ExternalProviderConfig, build_http_client_with_custom_ca, fetch_external_secret,
    mask_secret_preview, parse_ext_reference, test_external_provider,
};
pub use rotation::{SealedSecret, VaultService, account_secret_aad};

#[cfg(test)]
mod tests {
    use picket_core::new_id_v7;

    use super::account_secret_aad;
    use super::envelope::{generate_random_dek, open_with_key, seal_with_key};

    #[test]
    fn aead_prevents_ciphertext_transplanting_across_accounts() {
        let dek = generate_random_dek();
        let account_a = new_id_v7();
        let account_b = new_id_v7();

        let (ciphertext, nonce) =
            seal_with_key(&dek, &account_secret_aad(account_a), b"prod-root-password")
                .expect("seal should succeed");

        let decrypted = open_with_key(&dek, &account_secret_aad(account_a), &ciphertext, &nonce)
            .expect("decrypt with matching account AAD must succeed");
        assert_eq!(decrypted, b"prod-root-password");

        // Attempting to decrypt account_a's ciphertext under account_b's AAD MUST fail!
        let transplanted = open_with_key(&dek, &account_secret_aad(account_b), &ciphertext, &nonce);
        assert!(
            transplanted.is_err(),
            "ciphertext transplanted to another account_id must fail AAD verification"
        );
    }
}
