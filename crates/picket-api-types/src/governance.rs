use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetGroupDto {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub asset_ids: Vec<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAssetGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAssetGroupMembersRequest {
    pub asset_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkImportAssetsRequest {
    /// `"csv"` or `"json"`
    pub format: String,
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkImportAssetsResponse {
    pub imported: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateAccountSecretRequest {
    /// Optional explicit new secret; if omitted, Picket generates a 24-char cryptographically random password.
    pub new_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateAccountSecretResponse {
    pub account_id: Uuid,
    pub rotation_mode: String,
    pub secret_length: usize,
    pub rotated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoProviderDto {
    pub id: Uuid,
    pub name: String,
    pub provider_type: String,
    pub issuer_url: String,
    pub client_id: String,
    pub redirect_url: String,
    pub default_role: String,
    pub auto_provision: bool,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSsoProviderRequest {
    pub name: String,
    /// `"oidc" | "keycloak" | "feishu" | "wecom" | "dingtalk"`
    pub provider_type: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: Option<String>,
    #[serde(default = "default_member_role")]
    pub default_role: String,
    #[serde(default = "default_true")]
    pub auto_provision: bool,
}

fn default_member_role() -> String {
    "member".to_owned()
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSqlQueryRequest {
    pub sql: String,
    pub database: Option<String>,
    pub max_rows: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSqlQueryResponse {
    pub session_id: Uuid,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub row_count: usize,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub scrubbed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sPodSummaryDto {
    pub name: String,
    pub namespace: String,
    pub phase: String,
    pub containers: Vec<String>,
}

/// Request to mint a short-lived client OpenSSH user certificate (`POST /api/v1/auth/ssh-cert`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueSshCertRequest {
    /// Client's OpenSSH Ed25519/ECDSA public key line (e.g. `ssh-ed25519 AAAA...`).
    pub public_key: String,
    /// Optional certificate lifetime in seconds (clamped to `60..=86400`, default `28800` = 8h).
    pub ttl_secs: Option<u64>,
}

/// Short-lived OpenSSH User Certificate issued for passwordless native SSH login (`tsh` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueSshCertResponse {
    pub certificate: String,
    pub principal: String,
    pub key_id: String,
    pub valid_after: DateTime<Utc>,
    pub valid_before: DateTime<Utc>,
    pub ca_public_key: String,
}

/// Public SSO provider entry displayed on the unauthenticated login page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSsoProviderDto {
    pub id: Uuid,
    pub name: String,
    pub provider_type: String,
    pub login_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySyncUser {
    pub username: String,
    pub email: Option<String>,
    pub role: Option<String>,
    pub status: Option<String>,
    pub oidc_subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySyncRequest {
    pub users: Vec<DirectorySyncUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySyncResponse {
    pub created: usize,
    pub updated: usize,
    pub disabled: usize,
}
