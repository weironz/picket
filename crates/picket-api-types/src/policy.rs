use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDto {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub cedar_text: String,
    pub is_enabled: bool,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertPolicyRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub cedar_text: String,
    #[serde(default = "default_enabled")]
    pub is_enabled: bool,
}

const fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatePolicyRequest {
    pub user_id: Uuid,
    pub asset_id: Uuid,
    pub os_account: String,
    pub action: String,
    #[serde(default = "default_client_ip")]
    pub client_ip: String,
    #[serde(default = "default_true")]
    pub mfa_verified: bool,
    #[serde(default = "default_hour")]
    pub local_hour: i64,
    #[serde(default)]
    pub has_approved_ticket: bool,
}

fn default_client_ip() -> String {
    "127.0.0.1".to_string()
}

const fn default_true() -> bool {
    true
}

const fn default_hour() -> i64 {
    12
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatePolicyResponse {
    pub allowed: bool,
    pub matched_policy_ids: Vec<String>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPatternType {
    Regex,
    Prefix,
    Exact,
}

impl CommandPatternType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regex => "regex",
            Self::Prefix => "prefix",
            Self::Exact => "exact",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandRiskAction {
    AuditHigh,
    Review,
    Block,
    TerminateSession,
}

impl CommandRiskAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditHigh => "audit_high",
            Self::Review => "review",
            Self::Block => "block",
            Self::TerminateSession => "terminate_session",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRuleDto {
    pub id: Uuid,
    pub name: String,
    pub pattern_type: CommandPatternType,
    pub pattern: String,
    pub action: CommandRiskAction,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCommandRuleRequest {
    pub name: String,
    pub pattern_type: CommandPatternType,
    pub pattern: String,
    pub action: CommandRiskAction,
    #[serde(default = "default_enabled")]
    pub is_enabled: bool,
}
