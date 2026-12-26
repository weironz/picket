use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, PutPayload};
use picket_core::{AppError, StorageBackendConfig};

/// Unified session recording object store supporting local filesystem and S3-compatible backends (RustFS/MinIO/AWS S3/OSS).
#[derive(Clone)]
pub struct RecordingStore {
    inner: Arc<dyn ObjectStore>,
}

impl RecordingStore {
    pub fn from_config(cfg: &StorageBackendConfig) -> Result<Self, AppError> {
        let inner: Arc<dyn ObjectStore> = match cfg {
            StorageBackendConfig::Local { dir } => {
                std::fs::create_dir_all(Path::new(dir)).map_err(|e| {
                    AppError::Storage(format!("failed to create recording dir '{dir}': {e}"))
                })?;
                let fs = LocalFileSystem::new_with_prefix(dir).map_err(|e| {
                    AppError::Storage(format!("failed to initialize local recording store: {e}"))
                })?;
                Arc::new(fs)
            }
            StorageBackendConfig::S3 {
                endpoint,
                region,
                bucket,
                access_key,
                secret_key,
            } => {
                let mut builder = AmazonS3Builder::new()
                    .with_region(region)
                    .with_bucket_name(bucket)
                    .with_access_key_id(access_key)
                    .with_secret_access_key(secret_key)
                    .with_allow_http(endpoint.starts_with("http://"));
                if !endpoint.is_empty() {
                    builder = builder.with_endpoint(endpoint);
                }
                let s3 = builder.build().map_err(|e| {
                    AppError::Storage(format!("failed to build S3 recording store: {e}"))
                })?;
                Arc::new(s3)
            }
        };
        Ok(Self { inner })
    }

    pub async fn put_bytes(&self, object_key: &str, data: Bytes) -> Result<(), AppError> {
        let path = ObjectPath::from(object_key);
        self.inner
            .put(&path, PutPayload::from_bytes(data))
            .await
            .map_err(|e| {
                AppError::Storage(format!("failed to store recording '{object_key}': {e}"))
            })?;
        Ok(())
    }

    pub async fn get_bytes(&self, object_key: &str) -> Result<Bytes, AppError> {
        let path = ObjectPath::from(object_key);
        let result =
            self.inner.get(&path).await.map_err(|e| {
                AppError::NotFound(format!("recording '{object_key}' not found: {e}"))
            })?;
        result
            .bytes()
            .await
            .map_err(|e| AppError::Storage(format!("failed to read recording '{object_key}': {e}")))
    }
}
