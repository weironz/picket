use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::asset::AssetProtocol;
use crate::auth::PrincipalType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionClientSource {
    Web,
    NativeSsh,
    McpAgent,
    NativePg,
    NativeMysql,
    NativeRedis,
    K8sProxy,
    WebVnc,
}

impl SessionClientSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::NativeSsh => "native_ssh",
            Self::McpAgent => "mcp_agent",
            Self::NativePg => "native_pg",
            Self::NativeMysql => "native_mysql",
            Self::NativeRedis => "native_redis",
            Self::K8sProxy => "k8s_proxy",
            Self::WebVnc => "web_vnc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Closed,
    Terminated,
}

impl SessionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Closed => "closed",
            Self::Terminated => "terminated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTicketRequest {
    pub asset_id: Uuid,
    pub asset_account_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTicketResponse {
    pub ticket: String,
    pub expires_at: DateTime<Utc>,
    pub ws_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub principal_type: PrincipalType,
    pub sponsor_user_id: Option<Uuid>,
    pub asset_id: Uuid,
    pub asset_name: String,
    pub os_username: String,
    pub protocol: AssetProtocol,
    pub client_source: SessionClientSource,
    pub client_ip: String,
    pub gateway_node_id: String,
    pub status: SessionStatus,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub close_reason: Option<String>,
    pub has_recording: bool,
    pub ai_risk_summary: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminateSessionRequest {
    #[serde(default = "default_kill_reason")]
    pub reason: String,
}

fn default_kill_reason() -> String {
    "Terminated by administrator".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpEntryDto {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_at: Option<i64>,
    pub permissions: String,
}
