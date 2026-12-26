use std::collections::HashMap;
use std::sync::Arc;

use picket_core::{AppError, MasterKey, PlainSecret, new_id_v7};
use picket_db::{PgPool, VaultKeyRow};
use secrecy::{ExposeSecret, SecretBox};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::envelope::{KEY_LEN, generate_random_dek, open_with_key, seal_with_key};

/// Sealed secret envelope ready to persist in PostgreSQL.
#[derive(Debug, Clone)]
pub struct SealedSecret {
    pub dek_id: Uuid,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
}

/// Construct deterministic Additional Authenticated Data (AAD) binding an account secret
/// strictly to its `asset_account_id`, thwarting ciphertext transplanting across rows.
#[must_use]
pub fn account_secret_aad(asset_account_id: Uuid) -> [u8; 16] {
    *asset_account_id.as_bytes()
}

struct DekCache {
    active_dek_id: Uuid,
    deks: HashMap<Uuid, SecretBox<[u8; KEY_LEN]>>,
}

/// Envelope encryption service (`Root KEK` -> `DEK` -> `Secret`) with zero-downtime DEK rotation.
#[derive(Clone)]
pub struct VaultService {
    pool: PgPool,
    master_key: Arc<MasterKey>,
    cache: Arc<RwLock<DekCache>>,
}

impl VaultService {
    /// Initialize `VaultService`: load all existing DEKs from `vault_keys` (unwrapping with `master_key`),
    /// or generate and persist DEK v1 on a fresh database.
    pub async fn init(pool: PgPool, master_key: Arc<MasterKey>) -> Result<Self, AppError> {
        let rows =
            sqlx::query_as::<_, VaultKeyRow>("SELECT * FROM vault_keys ORDER BY key_version ASC")
                .fetch_all(&pool)
                .await
                .map_err(|e| AppError::Storage(format!("failed to load vault_keys: {e}")))?;

        let mut deks = HashMap::new();
        let mut active_dek_id = None;

        for row in rows {
            let aad = dek_aad(row.key_version);
            let mut plain = open_with_key(
                master_key.expose_bytes(),
                &aad,
                &row.encrypted_dek,
                &row.nonce,
            )?;
            if plain.len() != KEY_LEN {
                plain.zeroize();
                return Err(AppError::Crypto("unwrapped DEK has invalid length".into()));
            }
            let mut raw = [0u8; KEY_LEN];
            raw.copy_from_slice(&plain);
            plain.zeroize();
            let boxed = SecretBox::new(Box::new(raw));
            raw.zeroize();
            if row.state == "active" {
                active_dek_id = Some(row.id);
            }
            deks.insert(row.id, boxed);
        }

        let active_id = match active_dek_id {
            Some(id) => id,
            None => {
                let (id, boxed) = create_new_dek_row(&pool, &master_key, 1).await?;
                deks.insert(id, boxed);
                id
            }
        };

        Ok(Self {
            pool,
            master_key,
            cache: Arc::new(RwLock::new(DekCache {
                active_dek_id: active_id,
                deks,
            })),
        })
    }

    /// Seal arbitrary bytes under the currently active DEK with caller-provided AAD.
    pub async fn seal_bytes(&self, aad: &[u8], plaintext: &[u8]) -> Result<SealedSecret, AppError> {
        let guard = self.cache.read().await;
        let dek_id = guard.active_dek_id;
        let dek = guard
            .deks
            .get(&dek_id)
            .ok_or_else(|| AppError::Crypto("active DEK missing from cache".into()))?;
        let (ciphertext, nonce) = seal_with_key(dek.expose_secret(), aad, plaintext)?;
        Ok(SealedSecret {
            dek_id,
            ciphertext,
            nonce,
        })
    }

    /// Open arbitrary bytes encrypted under `dek_id`, strictly verifying `aad`.
    pub async fn open_bytes(
        &self,
        dek_id: Uuid,
        aad: &[u8],
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        let guard = self.cache.read().await;
        let dek = guard
            .deks
            .get(&dek_id)
            .ok_or_else(|| AppError::Crypto(format!("DEK {dek_id} not found")))?;
        open_with_key(dek.expose_secret(), aad, ciphertext, nonce)
    }

    /// Seal an asset account credential (password or SSH private key) binding `asset_account_id` into AEAD AAD.
    pub async fn seal_account_secret(
        &self,
        asset_account_id: Uuid,
        plaintext: &str,
    ) -> Result<SealedSecret, AppError> {
        let aad = account_secret_aad(asset_account_id);
        self.seal_bytes(&aad, plaintext.as_bytes()).await
    }

    /// Open an asset account credential, returning a zeroize-on-drop `PlainSecret`.
    pub async fn open_account_secret(
        &self,
        asset_account_id: Uuid,
        dek_id: Uuid,
        ciphertext: &[u8],
        nonce: &[u8],
    ) -> Result<PlainSecret, AppError> {
        let aad = account_secret_aad(asset_account_id);
        let mut bytes = self.open_bytes(dek_id, &aad, ciphertext, nonce).await?;
        let text = String::from_utf8(bytes.clone()).map_err(|_| {
            bytes.zeroize();
            AppError::Crypto("decrypted account secret is not valid UTF-8".into())
        })?;
        bytes.zeroize();
        Ok(PlainSecret::new(text))
    }

    /// Rotate the active DEK: marks previous active DEKs `decrypt_only` and activates a fresh DEK.
    pub async fn rotate_dek(&self) -> Result<Uuid, AppError> {
        let next_version: i32 =
            sqlx::query_scalar("SELECT COALESCE(MAX(key_version), 0) + 1 FROM vault_keys")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| {
                    AppError::Storage(format!("failed to compute next key_version: {e}"))
                })?;

        sqlx::query("UPDATE vault_keys SET state = 'decrypt_only' WHERE state = 'active'")
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to demote previous DEK: {e}")))?;

        let (new_id, boxed) =
            create_new_dek_row(&self.pool, &self.master_key, next_version).await?;

        let mut guard = self.cache.write().await;
        guard.deks.insert(new_id, boxed);
        guard.active_dek_id = new_id;
        Ok(new_id)
    }

    /// Return the currently active DEK identifier.
    pub async fn active_dek_id(&self) -> Uuid {
        self.cache.read().await.active_dek_id
    }
}

fn dek_aad(key_version: i32) -> [u8; 4] {
    key_version.to_be_bytes()
}

async fn create_new_dek_row(
    pool: &PgPool,
    master_key: &MasterKey,
    key_version: i32,
) -> Result<(Uuid, SecretBox<[u8; KEY_LEN]>), AppError> {
    let mut dek = generate_random_dek();
    let aad = dek_aad(key_version);
    let (encrypted_dek, nonce) = seal_with_key(master_key.expose_bytes(), &aad, &dek)?;
    let id = new_id_v7();

    sqlx::query(
        "INSERT INTO vault_keys (id, key_version, encrypted_dek, nonce, state) \
         VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(id)
    .bind(key_version)
    .bind(encrypted_dek)
    .bind(nonce)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to insert new DEK: {e}")))?;

    let boxed = SecretBox::new(Box::new(dek));
    dek.zeroize();
    Ok((id, boxed))
}
