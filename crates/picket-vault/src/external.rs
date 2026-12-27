//! External Secret Manager connectors (pure-Rust `reqwest` + `rustls-tls`) for:
//! - HashiCorp Vault (KV v2)
//! - OpenBao (KV v2 API-compatible)
//! - Infisical (v3 raw secrets REST API)
//!
//! Supports per-provider custom root CA PEM bundles and `ext://<slug>/<key>` reference resolution.

use std::time::Duration;

use picket_api_types::ExternalSecretProviderType;
use picket_core::{AppError, PlainSecret};
use serde_json::Value;

/// Runtime configuration for fetching a secret from an external secret manager.
#[derive(Debug, Clone)]
pub struct ExternalProviderConfig {
    pub slug: String,
    pub provider_type: ExternalSecretProviderType,
    pub base_url: String,
    /// Vault/OpenBao KV v2 mount name (e.g. `secret`) OR Infisical `workspaceId`.
    pub mount_or_workspace: String,
    /// Infisical `environment` slug (e.g. `prod`, `dev`). Unused by Vault/OpenBao.
    pub environment: String,
    /// Default secret path (e.g. `pam/prod` for Vault/OpenBao, `/pam` for Infisical).
    pub secret_path: String,
    /// Optional Vault Enterprise / OpenBao namespace (`X-Vault-Namespace`).
    pub namespace: Option<String>,
    /// Auth token (`X-Vault-Token` or Infisical `Authorization: Bearer`).
    pub token: String,
    /// Optional PEM root CA certificate bundle for internal/self-signed TLS endpoints.
    pub custom_ca_pem: Option<String>,
}

/// Build a pure-Rust `reqwest::Client` honoring optional per-target/per-provider custom CA PEM certificates.
pub fn build_http_client_with_custom_ca(
    custom_ca_pem: Option<&str>,
    timeout: Duration,
) -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if let Some(pem) = custom_ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|e| {
            AppError::BadRequest(format!("invalid custom CA PEM certificate bundle: {e}"))
        })?;
        if certs.is_empty() {
            return Err(AppError::BadRequest(
                "custom CA PEM contained no valid X.509 certificates".into(),
            ));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build TLS HTTP client: {e}")))
}

/// Parse an external secret reference formatted as `ext://<provider-slug>/<secret-key>`
/// or `ext://<provider-slug>/<path/to/secret>#<key>`.
#[must_use]
pub fn parse_ext_reference(raw: &str) -> Option<(String, Option<String>, String)> {
    let rest = raw.trim().strip_prefix("ext://")?;
    let (slug, tail) = rest.split_once('/')?;
    if slug.is_empty() || tail.is_empty() {
        return None;
    }
    if let Some((path, key)) = tail.split_once('#') {
        if key.is_empty() {
            return None;
        }
        Some((slug.to_string(), Some(path.to_string()), key.to_string()))
    } else {
        Some((slug.to_string(), None, tail.to_string()))
    }
}

/// Masked preview helper for safe UI diagnostics (never returns full secret plaintext).
#[must_use]
pub fn mask_secret_preview(secret: &str) -> String {
    let len = secret.chars().count();
    if len <= 4 {
        return "****".to_string();
    }
    let tail: String = secret.chars().skip(len - 2).collect();
    format!("{}****{tail}", secret.chars().take(2).collect::<String>())
}

/// Verify connectivity and token validity against HashiCorp Vault, OpenBao, or Infisical.
pub async fn test_external_provider(cfg: &ExternalProviderConfig) -> Result<String, AppError> {
    let client =
        build_http_client_with_custom_ca(cfg.custom_ca_pem.as_deref(), Duration::from_secs(10))?;
    let base = cfg.base_url.trim_end_matches('/');

    match cfg.provider_type {
        ExternalSecretProviderType::Vault | ExternalSecretProviderType::Openbao => {
            let url = format!("{base}/v1/sys/health");
            let mut req = client.get(&url);
            if !cfg.token.is_empty() {
                req = req.header("X-Vault-Token", &cfg.token);
            }
            if let Some(ns) = cfg.namespace.as_deref().filter(|s| !s.is_empty()) {
                req = req.header("X-Vault-Namespace", ns);
            }
            let resp = req.send().await.map_err(|e| {
                AppError::Protocol(format!(
                    "{} health check failed ({url}): {e}",
                    cfg.provider_type.as_str()
                ))
            })?;
            let status = resp.status();
            // Vault/OpenBao /sys/health returns 200 (active), 429 (standby), 472 (DR), 473 (perf standby)
            if status.is_success() || matches!(status.as_u16(), 429 | 472 | 473) {
                Ok(format!(
                    "{} endpoint reachable (HTTP {})",
                    cfg.provider_type.as_str(),
                    status.as_u16()
                ))
            } else {
                Err(AppError::Protocol(format!(
                    "{} health check returned HTTP {}",
                    cfg.provider_type.as_str(),
                    status.as_u16()
                )))
            }
        }
        ExternalSecretProviderType::Infisical => {
            let url = format!("{base}/api/status");
            let resp = client
                .get(&url)
                .header("Authorization", format!("Bearer {}", cfg.token))
                .send()
                .await
                .map_err(|e| AppError::Protocol(format!("Infisical status check failed: {e}")))?;
            if resp.status().is_success() {
                Ok(format!(
                    "Infisical endpoint reachable (HTTP {})",
                    resp.status().as_u16()
                ))
            } else {
                Err(AppError::Protocol(format!(
                    "Infisical status check returned HTTP {}",
                    resp.status().as_u16()
                )))
            }
        }
    }
}

/// Fetch a single secret value from HashiCorp Vault KV v2, OpenBao KV v2, or Infisical v3.
pub async fn fetch_external_secret(
    cfg: &ExternalProviderConfig,
    key: &str,
    path_override: Option<&str>,
) -> Result<PlainSecret, AppError> {
    let client =
        build_http_client_with_custom_ca(cfg.custom_ca_pem.as_deref(), Duration::from_secs(10))?;
    let base = cfg.base_url.trim_end_matches('/');
    let effective_path = path_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.secret_path.trim());

    match cfg.provider_type {
        ExternalSecretProviderType::Vault | ExternalSecretProviderType::Openbao => {
            let mount = cfg.mount_or_workspace.trim_matches('/');
            let path = effective_path.trim_matches('/');
            let url = format!("{base}/v1/{mount}/data/{path}");
            let mut req = client.get(&url).header("X-Vault-Token", &cfg.token);
            if let Some(ns) = cfg.namespace.as_deref().filter(|s| !s.is_empty()) {
                req = req.header("X-Vault-Namespace", ns);
            }
            let resp = req.send().await.map_err(|e| {
                AppError::Protocol(format!(
                    "failed to query {} at {url}: {e}",
                    cfg.provider_type.as_str()
                ))
            })?;
            if !resp.status().is_success() {
                let code = resp.status().as_u16();
                return Err(AppError::NotFound(format!(
                    "{} secret read failed with HTTP {code} at '{mount}/data/{path}'",
                    cfg.provider_type.as_str()
                )));
            }
            let body: Value = resp.json().await.map_err(|e| {
                AppError::Protocol(format!("invalid Vault/OpenBao JSON response: {e}"))
            })?;
            let val = body
                .pointer(&format!("/data/data/{key}"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::NotFound(format!(
                        "key '{key}' not found in {} KV v2 path '{path}'",
                        cfg.provider_type.as_str()
                    ))
                })?;
            Ok(PlainSecret::new(val.to_string()))
        }
        ExternalSecretProviderType::Infisical => {
            let norm_path = if effective_path.is_empty() {
                "/"
            } else {
                effective_path
            };
            let url = format!("{base}/api/v3/secrets/raw/{key}");
            let resp = client
                .get(&url)
                .header("Authorization", format!("Bearer {}", cfg.token))
                .query(&[
                    ("workspaceId", cfg.mount_or_workspace.as_str()),
                    ("environment", cfg.environment.as_str()),
                    ("secretPath", norm_path),
                ])
                .send()
                .await
                .map_err(|e| AppError::Protocol(format!("failed to query Infisical: {e}")))?;
            if !resp.status().is_success() {
                return Err(AppError::NotFound(format!(
                    "Infisical secret '{key}' read failed with HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| AppError::Protocol(format!("invalid Infisical JSON response: {e}")))?;
            let val = body
                .pointer("/secret/secretValue")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::NotFound(format!(
                        "key '{key}' missing from Infisical secret response"
                    ))
                })?;
            Ok(PlainSecret::new(val.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ext_reference_handles_simple_and_path_forms() {
        assert_eq!(
            parse_ext_reference("ext://prod-vault/db_password"),
            Some(("prod-vault".into(), None, "db_password".into()))
        );
        assert_eq!(
            parse_ext_reference("ext://infisical/pam/ssh#root_pass"),
            Some((
                "infisical".into(),
                Some("pam/ssh".into()),
                "root_pass".into()
            ))
        );
        assert_eq!(parse_ext_reference("plain-password"), None);
    }

    #[test]
    fn mask_secret_preview_never_exposes_full_value() {
        assert_eq!(mask_secret_preview("abc"), "****");
        assert_eq!(mask_secret_preview("supersecret99"), "su****99");
    }
}
