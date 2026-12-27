use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use hmac::{Hmac, Mac};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, PutPayload};
use picket_core::{AppError, StorageBackendConfig};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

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

    /// Initialize store and best-effort auto-create the S3 bucket (for zero-config RustFS / MinIO deployments).
    pub async fn init_from_config(cfg: &StorageBackendConfig) -> Result<Self, AppError> {
        if let StorageBackendConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key,
            secret_key,
        } = cfg
            && !endpoint.is_empty()
            && !bucket.is_empty()
            && !access_key.is_empty()
            && !secret_key.is_empty()
        {
            match ensure_bucket_exists(endpoint, region, bucket, access_key, secret_key).await {
                Ok(true) => {
                    tracing::info!(bucket = %bucket, endpoint = %endpoint, "created missing S3 recording bucket");
                }
                Ok(false) => {
                    tracing::debug!(bucket = %bucket, endpoint = %endpoint, "verified S3 recording bucket exists");
                }
                Err(err) => {
                    tracing::warn!(bucket = %bucket, endpoint = %endpoint, error = %err, "auto-creating S3 recording bucket failed; continuing");
                }
            }
        }
        Self::from_config(cfg)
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

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| AppError::Storage(format!("invalid HMAC key: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

struct S3SigV4Params<'a> {
    host: &'a str,
    region: &'a str,
    access_key: &'a str,
    secret_key: &'a str,
    amz_date: &'a str,
    date_stamp: &'a str,
}

fn sign_s3_request(
    method: &str,
    canonical_uri: &str,
    params: &S3SigV4Params<'_>,
) -> Result<(String, String), AppError> {
    let payload_hash = sha256_hex(b"");
    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{}\n",
        params.host, params.amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{}/{}/s3/aws4_request", params.date_stamp, params.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{credential_scope}\n{}",
        params.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", params.secret_key).as_bytes(),
        params.date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, params.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        params.access_key
    );
    Ok((authorization, payload_hash))
}

/// Pure-Rust AWS SigV4 HEAD/PUT helper ensuring a path-style S3 bucket exists (RustFS / MinIO / S3).
/// Returns `Ok(true)` if the bucket was created, `Ok(false)` if it already existed.
pub async fn ensure_bucket_exists(
    endpoint: &str,
    region: &str,
    bucket: &str,
    access_key: &str,
    secret_key: &str,
) -> Result<bool, AppError> {
    let base = endpoint.trim_end_matches('/');
    let url = format!("{base}/{bucket}");
    let parsed = reqwest::Url::parse(&url)
        .map_err(|e| AppError::Storage(format!("invalid S3 endpoint URL '{url}': {e}")))?;
    let host = match parsed.port() {
        Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or("localhost")),
        None => parsed.host_str().unwrap_or("localhost").to_string(),
    };
    let canonical_uri = parsed.path().to_string();
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let sig_params = S3SigV4Params {
        host: &host,
        region,
        access_key,
        secret_key,
        amz_date: &amz_date,
        date_stamp: &date_stamp,
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| AppError::Storage(format!("failed to create S3 HTTP client: {e}")))?;

    let (head_auth, payload_hash) = sign_s3_request("HEAD", &canonical_uri, &sig_params)?;
    let head_resp = client
        .head(&url)
        .header("host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("authorization", head_auth)
        .send()
        .await
        .map_err(|e| AppError::Storage(format!("S3 HEAD bucket request failed: {e}")))?;

    if head_resp.status().is_success() || head_resp.status().as_u16() == 403 {
        return Ok(false);
    }

    let (put_auth, put_hash) = sign_s3_request("PUT", &canonical_uri, &sig_params)?;
    let put_resp = client
        .put(&url)
        .header("host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &put_hash)
        .header("authorization", put_auth)
        .send()
        .await
        .map_err(|e| AppError::Storage(format!("S3 PUT bucket request failed: {e}")))?;

    let code = put_resp.status().as_u16();
    if put_resp.status().is_success() || code == 409 {
        return Ok(put_resp.status().is_success());
    }
    let body = put_resp.text().await.unwrap_or_default();
    if body.contains("BucketAlreadyOwnedByYou") || body.contains("BucketAlreadyExists") {
        return Ok(false);
    }
    Err(AppError::Storage(format!(
        "S3 PUT bucket '{bucket}' failed with HTTP {code}: {body}"
    )))
}
