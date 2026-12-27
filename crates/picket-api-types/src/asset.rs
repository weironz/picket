use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::PqcMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetProtocol {
    Ssh,
    Postgres,
    Mysql,
    Redis,
    Rdp,
    Vnc,
    K8s,
}

impl AssetProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Redis => "redis",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::K8s => "k8s",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetAuthMode {
    SshCa,
    Vault,
}

impl AssetAuthMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SshCa => "ssh_ca",
            Self::Vault => "vault",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetEnv {
    Dev,
    Staging,
    Prod,
}

impl AssetEnv {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Prod => "prod",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretType {
    NoneCa,
    Password,
    SshKey,
    BearerToken,
}

impl SecretType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoneCa => "none_ca",
            Self::Password => "password",
            Self::SshKey => "ssh_key",
            Self::BearerToken => "bearer_token",
        }
    }
}

/// Public representation of a managed asset account (never returns plaintext or ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetAccountDto {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub os_username: String,
    pub secret_type: SecretType,
    pub has_secret: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetDto {
    pub id: Uuid,
    pub name: String,
    pub protocol: AssetProtocol,
    pub host: String,
    pub port: u16,
    pub auth_mode: AssetAuthMode,
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    pub env: AssetEnv,
    pub host_key_fingerprint: Option<String>,
    #[serde(default)]
    pub has_custom_ca: bool,
    #[serde(default)]
    pub pqc_mode: PqcMode,
    pub tags: BTreeMap<String, String>,
    pub accounts: Vec<AssetAccountDto>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAssetRequest {
    pub name: String,
    #[serde(default = "default_ssh_protocol")]
    pub protocol: AssetProtocol,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: AssetAuthMode,
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    #[serde(default = "default_env")]
    pub env: AssetEnv,
    pub host_key_fingerprint: Option<String>,
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    #[serde(default)]
    pub pqc_mode: PqcMode,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

const fn default_ssh_protocol() -> AssetProtocol {
    AssetProtocol::Ssh
}

const fn default_ssh_port() -> u16 {
    22
}

const fn default_auth_mode() -> AssetAuthMode {
    AssetAuthMode::SshCa
}

const fn default_env() -> AssetEnv {
    AssetEnv::Dev
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAssetAccountRequest {
    pub os_username: String,
    pub secret_type: SecretType,
    /// Write-only secret material (password or PEM private key), encrypted with Vault envelope AAD.
    pub secret_plaintext: Option<String>,
}
