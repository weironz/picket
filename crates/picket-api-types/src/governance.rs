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
    /// When true, Picket connects to the target host/DB and applies the password change atomically before committing Vault.
    #[serde(default)]
    pub apply_to_target: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateAccountSecretResponse {
    pub account_id: Uuid,
    pub rotation_mode: String,
    pub secret_length: usize,
    #[serde(default)]
    pub applied_to_target: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationScheduleDto {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub asset_account_id: Uuid,
    pub interval_hours: i32,
    pub apply_to_target: bool,
    pub is_enabled: bool,
    pub last_run_at: Option<DateTime<Utc>>,
    pub next_run_at: DateTime<Utc>,
    pub last_status: String,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRotationScheduleRequest {
    pub asset_id: Uuid,
    pub asset_account_id: Uuid,
    #[serde(default = "default_rotation_interval_hours")]
    pub interval_hours: i32,
    #[serde(default = "default_true")]
    pub apply_to_target: bool,
}

const fn default_rotation_interval_hours() -> i32 {
    168
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandApprovalDto {
    pub id: Uuid,
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub asset_id: Uuid,
    pub rule_name: String,
    pub command_text: String,
    pub status: String,
    pub decided_by: Option<Uuid>,
    pub decision_note: String,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAppDto {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub upstream_url: String,
    pub agent_id: Option<Uuid>,
    pub env: String,
    pub description: String,
    pub proxy_path: String,
    /// Optional wildcard subdomain URL when `PICKET_APPS_DOMAIN` is configured (e.g. `https://<slug>.apps.picket.local`).
    #[serde(default)]
    pub subdomain_url: Option<String>,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWebAppRequest {
    pub name: String,
    pub slug: String,
    pub upstream_url: String,
    pub agent_id: Option<Uuid>,
    #[serde(default = "default_dev_env")]
    pub env: String,
    #[serde(default)]
    pub description: String,
    /// Optional Vault-encrypted static HTTP headers injected into upstream requests (e.g. `Authorization`).
    #[serde(default)]
    pub inject_headers: std::collections::BTreeMap<String, String>,
}

fn default_dev_env() -> String {
    "dev".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sAuditEventDto {
    pub id: Uuid,
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub asset_id: Uuid,
    pub namespace: String,
    pub resource_kind: String,
    pub resource_name: String,
    pub verb: String,
    pub request_path: String,
    pub status_code: i32,
    pub client_ip: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sClientCertResponse {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub expires_at: DateTime<Utc>,
    pub kubeconfig_yaml: String,
}

// === Phase 6: Machine ID (`tbot` workload short-lived certificate renewal) ===

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineBotDto {
    pub id: Uuid,
    pub name: String,
    pub principal_username: String,
    pub allowed_principals: Vec<String>,
    pub ttl_secs: i32,
    pub is_enabled: bool,
    pub last_renewed_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMachineBotRequest {
    pub name: String,
    pub principal_username: String,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    #[serde(default = "default_bot_ttl_secs")]
    pub ttl_secs: i32,
    /// Optional bot token expiration in days (default: 90).
    pub expires_in_days: Option<i64>,
}

const fn default_bot_ttl_secs() -> i32 {
    3600
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMachineBotResponse {
    pub bot: MachineBotDto,
    /// Plaintext bearer token shown once (`pkt_bot_...`).
    pub bot_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewBotCredentialsRequest {
    /// Bot's OpenSSH public key line (`ssh-ed25519 AAAA...`) to sign into a short-lived SSH User Certificate.
    pub ssh_public_key: String,
    /// Optional extra SANs (DNS or IP) to embed in the workload X.509 mTLS certificate.
    #[serde(default)]
    pub tls_sans: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewBotCredentialsResponse {
    pub bot_name: String,
    pub principal: String,
    pub ssh_certificate: String,
    pub ssh_ca_public_key: String,
    pub tls_cert_pem: String,
    pub tls_key_pem: String,
    pub ca_cert_pem: String,
    pub expires_at: DateTime<Utc>,
}
