use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{AppError, MasterKey};

/// Runtime deployment role of a `picket-server` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    All,
    Control,
    Gateway,
    Worker,
}

impl NodeRole {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Control => "control",
            Self::Gateway => "gateway",
            Self::Worker => "worker",
        }
    }
}

impl FromStr for NodeRole {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "control" => Ok(Self::Control),
            "gateway" => Ok(Self::Gateway),
            "worker" => Ok(Self::Worker),
            other => Err(AppError::Config(format!(
                "invalid PICKET_ROLE '{other}': expected one of all, control, gateway, worker"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackendConfig {
    Local {
        dir: String,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        access_key: String,
        secret_key: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    role: Option<String>,
    node_id: Option<String>,
    public_url: Option<String>,
    http_bind: Option<String>,
    ssh_bind: Option<String>,
    database_url: Option<String>,
    storage_backend: Option<String>,
    local_recording_dir: Option<String>,
    session_idle_timeout_secs: Option<u64>,
}

/// Unified runtime configuration merged from optional `picket.toml` and `PICKET_*` environment variables.
#[derive(Debug)]
pub struct PicketConfig {
    pub role: NodeRole,
    pub node_id: String,
    pub public_url: String,
    pub http_bind: SocketAddr,
    pub ssh_bind: SocketAddr,
    pub database_url: Option<String>,
    pub master_key: Option<MasterKey>,
    pub storage: StorageBackendConfig,
    pub oidc: Option<OidcConfig>,
    pub init_admin_user: String,
    pub init_admin_password: Option<String>,
    pub session_idle_timeout_secs: u64,
}

impl PicketConfig {
    /// Load configuration from optional `PICKET_CONFIG_FILE` (or `./picket.toml`) overlaid by environment variables.
    pub fn from_env() -> Result<Self, AppError> {
        let config_path =
            std::env::var("PICKET_CONFIG_FILE").unwrap_or_else(|_| "picket.toml".to_string());
        let file_cfg = if Path::new(&config_path).exists() {
            let content = std::fs::read_to_string(&config_path).map_err(|e| {
                AppError::Config(format!("failed to read config file '{config_path}': {e}"))
            })?;
            toml::from_str::<FileConfig>(&content).map_err(|e| {
                AppError::Config(format!("failed to parse TOML config '{config_path}': {e}"))
            })?
        } else {
            FileConfig::default()
        };

        let role_raw = std::env::var("PICKET_ROLE")
            .ok()
            .or(file_cfg.role)
            .unwrap_or_else(|| "all".to_string());
        let role = NodeRole::from_str(&role_raw)?;

        let node_id = std::env::var("PICKET_NODE_ID")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file_cfg.node_id)
            .unwrap_or_else(|| format!("picket-{}", crate::new_id_v7()));

        let public_url = std::env::var("PICKET_PUBLIC_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file_cfg.public_url)
            .unwrap_or_else(|| "http://localhost:8443".to_string());

        let http_raw = std::env::var("PICKET_HTTP_BIND")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file_cfg.http_bind)
            .unwrap_or_else(|| "0.0.0.0:8443".to_string());
        let http_bind = http_raw
            .parse::<SocketAddr>()
            .map_err(|e| AppError::Config(format!("invalid PICKET_HTTP_BIND '{http_raw}': {e}")))?;

        let ssh_raw = std::env::var("PICKET_SSH_BIND")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file_cfg.ssh_bind)
            .unwrap_or_else(|| "0.0.0.0:2222".to_string());
        let ssh_bind = ssh_raw
            .parse::<SocketAddr>()
            .map_err(|e| AppError::Config(format!("invalid PICKET_SSH_BIND '{ssh_raw}': {e}")))?;

        let database_url = std::env::var("DATABASE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file_cfg.database_url);

        let master_key = match std::env::var("PICKET_MASTER_KEY") {
            Ok(val) if !val.trim().is_empty() => Some(MasterKey::from_hex(&val)?),
            _ => None,
        };

        let storage_kind = std::env::var("PICKET_STORAGE_BACKEND")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file_cfg.storage_backend)
            .unwrap_or_else(|| "local".to_string());

        let storage = match storage_kind.to_ascii_lowercase().as_str() {
            "local" => {
                let dir = std::env::var("PICKET_LOCAL_RECORDING_DIR")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .or(file_cfg.local_recording_dir)
                    .unwrap_or_else(|| "./.dev-data/recordings".to_string());
                StorageBackendConfig::Local { dir }
            }
            "s3" => StorageBackendConfig::S3 {
                endpoint: std::env::var("PICKET_S3_ENDPOINT").unwrap_or_default(),
                region: std::env::var("PICKET_S3_REGION")
                    .unwrap_or_else(|_| "us-east-1".to_string()),
                bucket: std::env::var("PICKET_S3_BUCKET")
                    .unwrap_or_else(|_| "picket-recordings".to_string()),
                access_key: std::env::var("PICKET_S3_ACCESS_KEY").unwrap_or_default(),
                secret_key: std::env::var("PICKET_S3_SECRET_KEY").unwrap_or_default(),
            },
            other => {
                return Err(AppError::Config(format!(
                    "unsupported PICKET_STORAGE_BACKEND '{other}': expected 'local' or 's3'"
                )));
            }
        };

        let oidc = match (
            std::env::var("PICKET_OIDC_ISSUER_URL")
                .ok()
                .filter(|v| !v.is_empty()),
            std::env::var("PICKET_OIDC_CLIENT_ID")
                .ok()
                .filter(|v| !v.is_empty()),
        ) {
            (Some(issuer_url), Some(client_id)) => Some(OidcConfig {
                issuer_url,
                client_id,
                client_secret: std::env::var("PICKET_OIDC_CLIENT_SECRET").unwrap_or_default(),
                redirect_url: std::env::var("PICKET_OIDC_REDIRECT_URL")
                    .unwrap_or_else(|_| format!("{public_url}/api/v1/auth/oidc/callback")),
            }),
            _ => None,
        };

        let init_admin_user = std::env::var("PICKET_INIT_ADMIN_USER")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "admin".to_string());
        let init_admin_password = std::env::var("PICKET_INIT_ADMIN_PASSWORD")
            .ok()
            .filter(|v| !v.is_empty());

        let session_idle_timeout_secs = std::env::var("PICKET_SESSION_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .or(file_cfg.session_idle_timeout_secs)
            .unwrap_or(1800);

        Ok(Self {
            role,
            node_id,
            public_url,
            http_bind,
            ssh_bind,
            database_url,
            master_key,
            storage,
            oidc,
            init_admin_user,
            init_admin_password,
            session_idle_timeout_secs,
        })
    }
}
