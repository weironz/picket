use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTokenDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub agent_username: String,
    pub sponsor_user_id: Uuid,
    pub sponsor_username: String,
    pub name: String,
    pub allowed_tools: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMcpTokenRequest {
    pub name: String,
    pub agent_username: String,
    #[serde(default = "default_mcp_tools")]
    pub allowed_tools: Vec<String>,
    #[serde(default = "default_mcp_ttl_days")]
    pub ttl_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMcpTokenResponse {
    pub token_info: McpTokenDto,
    pub raw_token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Executed,
}

impl McpApprovalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Executed => "executed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpApprovalDto {
    pub id: Uuid,
    pub mcp_token_id: Uuid,
    pub agent_user_id: Uuid,
    pub agent_username: String,
    pub sponsor_user_id: Uuid,
    pub sponsor_username: String,
    pub asset_id: Uuid,
    pub asset_name: String,
    pub os_username: String,
    pub command_text: String,
    pub rationale: String,
    pub status: McpApprovalStatus,
    pub decided_by: Option<Uuid>,
    pub decision_note: String,
    pub decided_at: Option<DateTime<Utc>>,
    pub executed_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftPolicyRequest {
    pub prompt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftPolicyResponse {
    pub suggested_name: String,
    pub cedar_text: String,
    pub schema_valid: bool,
    pub validation_error: Option<String>,
    pub generator: String,
}

fn default_mcp_tools() -> Vec<String> {
    vec![
        "list_authorized_assets".to_owned(),
        "ssh_exec_readonly".to_owned(),
    ]
}

const fn default_mcp_ttl_days() -> u32 {
    30
}
