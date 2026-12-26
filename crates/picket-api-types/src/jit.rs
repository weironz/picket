use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Revoked,
}

impl AccessRequestStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequestDto {
    pub id: Uuid,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub asset_id: Uuid,
    pub asset_name: String,
    pub asset_account_id: Option<Uuid>,
    pub os_username: String,
    pub action: String,
    pub reason: String,
    pub duration_mins: i32,
    pub status: AccessRequestStatus,
    pub approver_id: Option<Uuid>,
    pub approver_username: Option<String>,
    pub decision_note: String,
    pub approved_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAccessRequestPayload {
    pub asset_id: Uuid,
    pub os_username: String,
    #[serde(default = "default_jit_action")]
    pub action: String,
    pub reason: String,
    #[serde(default = "default_jit_duration_mins")]
    pub duration_mins: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideAccessRequestPayload {
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookProvider {
    Wecom,
    Feishu,
    Dingtalk,
    Generic,
}

impl WebhookProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wecom => "wecom",
            Self::Feishu => "feishu",
            Self::Dingtalk => "dingtalk",
            Self::Generic => "generic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookChannelDto {
    pub id: Uuid,
    pub name: String,
    pub provider: WebhookProvider,
    pub is_enabled: bool,
    pub has_signing_secret: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWebhookChannelRequest {
    pub name: String,
    pub provider: WebhookProvider,
    pub webhook_url: String,
    #[serde(default)]
    pub signing_secret: Option<String>,
}

fn default_jit_action() -> String {
    "ssh:connect".to_owned()
}

const fn default_jit_duration_mins() -> i32 {
    60
}
