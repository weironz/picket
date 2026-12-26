use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandChannelType {
    Pty,
    Exec,
    Sftp,
    Sql,
    K8sApi,
    McpReadonly,
    McpWrite,
}

impl CommandChannelType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pty => "pty",
            Self::Exec => "exec",
            Self::Sftp => "sftp",
            Self::Sql => "sql",
            Self::K8sApi => "k8s_api",
            Self::McpReadonly => "mcp_readonly",
            Self::McpWrite => "mcp_write",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCommandDto {
    pub id: Uuid,
    pub session_id: Uuid,
    pub executed_at: DateTime<Utc>,
    pub offset_ms: i64,
    pub channel_type: CommandChannelType,
    pub command_text: String,
    pub risk_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingDto {
    pub session_id: Uuid,
    pub format: String,
    pub object_key: String,
    pub size_bytes: i64,
    pub duration_ms: i64,
    pub sha256_checksum: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor_id: Option<Uuid>,
    pub event_type: String,
    pub target_type: String,
    pub target_id: Option<String>,
    pub client_ip: Option<String>,
    pub decision: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSearchQuery {
    pub q: Option<String>,
    pub session_id: Option<Uuid>,
    pub page: Option<u32>,
    pub page_size: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFindingDto {
    pub severity: String,
    pub category: String,
    pub command_excerpt: String,
    pub offset_ms: i64,
    pub explanation_zh: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRiskSummaryDto {
    pub session_id: Uuid,
    pub risk_score: u8,
    pub risk_level: String,
    pub summary_zh: String,
    pub findings: Vec<RiskFindingDto>,
    pub recommended_actions: Vec<String>,
    pub analyzer: String,
    pub scrubbed_command_count: usize,
    pub analyzed_at: DateTime<Utc>,
}
