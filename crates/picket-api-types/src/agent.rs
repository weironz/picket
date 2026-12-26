use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    Host,
    Subnet,
}

impl AgentMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Subnet => "subnet",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Online,
    Offline,
    Revoked,
}

impl AgentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDto {
    pub id: Uuid,
    pub name: String,
    pub mode: AgentMode,
    pub allowed_cidrs: Vec<String>,
    pub status: AgentStatus,
    pub version: String,
    pub cert_fingerprint: String,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAgentTokenRequest {
    #[serde(default)]
    pub name_hint: String,
    #[serde(default = "default_agent_mode")]
    pub mode: AgentMode,
    #[serde(default = "default_host_cidrs")]
    pub allowed_cidrs: Vec<String>,
    #[serde(default = "default_token_ttl_mins")]
    pub ttl_mins: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAgentTokenResponse {
    pub id: Uuid,
    pub enrollment_token: String,
    pub mode: AgentMode,
    pub allowed_cidrs: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub enroll_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollAgentRequest {
    pub enrollment_token: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollAgentResponse {
    pub agent: AgentDto,
    pub auth_token: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub cert_expires_at: DateTime<Utc>,
}

const fn default_agent_mode() -> AgentMode {
    AgentMode::Host
}

fn default_host_cidrs() -> Vec<String> {
    vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]
}

const fn default_token_ttl_mins() -> u32 {
    60
}
