use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::UserRole;

/// Post-Quantum Cryptography (PQC) key exchange policy mode for SSH / TLS connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcMode {
    /// Classical algorithms only (default legacy compatibility).
    Default,
    /// Prefer hybrid ML-KEM (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) with classical fallback.
    #[default]
    Preferred,
    /// Require hybrid ML-KEM post-quantum key exchange; reject classical-only peers.
    Required,
}

impl PqcMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Preferred => "preferred",
            Self::Required => "required",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" | "off" | "classical" => Self::Default,
            "required" | "strict" => Self::Required,
            _ => Self::Preferred,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcPolicyDto {
    pub ssh_kex_mode: PqcMode,
    pub algorithms: Vec<String>,
    pub tls_pqc_enabled: bool,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePqcPolicyRequest {
    pub ssh_kex_mode: PqcMode,
}

// --- Native LDAP / Active Directory DTOs ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapProviderDto {
    pub id: Uuid,
    pub name: String,
    pub server_url: String,
    pub use_starttls: bool,
    pub bind_dn: String,
    pub has_bind_password: bool,
    pub base_dn: String,
    pub user_filter: String,
    pub group_filter: String,
    pub username_attr: String,
    pub email_attr: String,
    pub default_role: UserRole,
    pub auto_provision: bool,
    pub has_custom_ca: bool,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateLdapProviderRequest {
    pub name: String,
    pub server_url: String,
    #[serde(default)]
    pub use_starttls: bool,
    pub bind_dn: String,
    pub bind_password: Option<String>,
    pub base_dn: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    #[serde(default = "default_username_attr")]
    pub username_attr: String,
    #[serde(default = "default_email_attr")]
    pub email_attr: String,
    #[serde(default = "default_member_role")]
    pub default_role: UserRole,
    #[serde(default = "default_true")]
    pub auto_provision: bool,
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
}

fn default_user_filter() -> String {
    "(|(uid={username})(sAMAccountName={username})(userPrincipalName={username}))".to_string()
}

fn default_group_filter() -> String {
    "(member={user_dn})".to_string()
}

fn default_username_attr() -> String {
    "uid".to_string()
}

fn default_email_attr() -> String {
    "mail".to_string()
}

const fn default_member_role() -> UserRole {
    UserRole::Member
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapSyncResultDto {
    pub provider_id: Uuid,
    pub discovered: usize,
    pub created: usize,
    pub updated: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionTestResultDto {
    pub ok: bool,
    pub message: String,
}

// --- External Secret Manager DTOs (Infisical / HashiCorp Vault / OpenBao) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSecretProviderType {
    Infisical,
    Vault,
    Openbao,
}

impl ExternalSecretProviderType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Infisical => "infisical",
            Self::Vault => "vault",
            Self::Openbao => "openbao",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "infisical" => Self::Infisical,
            "openbao" => Self::Openbao,
            _ => Self::Vault,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSecretProviderDto {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub provider_type: ExternalSecretProviderType,
    pub base_url: String,
    pub mount_or_workspace: String,
    pub environment: String,
    pub secret_path: String,
    pub namespace: Option<String>,
    pub has_token: bool,
    pub has_custom_ca: bool,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateExternalSecretProviderRequest {
    pub name: String,
    pub slug: String,
    pub provider_type: ExternalSecretProviderType,
    pub base_url: String,
    #[serde(default = "default_mount")]
    pub mount_or_workspace: String,
    #[serde(default = "default_secret_env")]
    pub environment: String,
    #[serde(default = "default_secret_path")]
    pub secret_path: String,
    #[serde(default)]
    pub namespace: Option<String>,
    pub token: Option<String>,
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
}

fn default_mount() -> String {
    "secret".to_string()
}

fn default_secret_env() -> String {
    "prod".to_string()
}

fn default_secret_path() -> String {
    "/".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchExternalSecretRequest {
    pub key: String,
    #[serde(default)]
    pub path_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchExternalSecretResponse {
    pub provider_slug: String,
    pub key: String,
    pub resolved: bool,
    pub length: usize,
    /// Masked preview for UI verification (never exposes raw secret unless explicitly requested by admin tooling).
    pub preview: String,
}
