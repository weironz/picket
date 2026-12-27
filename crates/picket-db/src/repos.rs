use chrono::{DateTime, Utc};
use picket_core::AppError;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub email: Option<String>,
    pub principal_type: String,
    pub sponsor_user_id: Option<Uuid>,
    pub password_hash: Option<String>,
    pub totp_secret_enc: Option<Vec<u8>>,
    pub totp_nonce: Option<Vec<u8>>,
    pub totp_dek_id: Option<Uuid>,
    pub totp_enabled: bool,
    pub oidc_subject: Option<String>,
    pub ssh_public_key: Option<String>,
    pub status: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserSessionRow {
    pub id: Uuid,
    pub token_hash: Vec<u8>,
    pub user_id: Uuid,
    pub mfa_verified: bool,
    pub client_ip: String,
    pub user_agent: String,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserGroupRow {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VaultKeyRow {
    pub id: Uuid,
    pub key_version: i32,
    pub encrypted_dek: Vec<u8>,
    pub nonce: Vec<u8>,
    pub state: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CaKeypairRow {
    pub id: Uuid,
    pub ca_type: String,
    pub public_key: String,
    pub encrypted_private_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub dek_id: Uuid,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssetRow {
    pub id: Uuid,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub auth_mode: String,
    pub agent_id: Option<Uuid>,
    pub host_key_fingerprint: Option<String>,
    pub custom_ca_pem: Option<String>,
    pub pqc_mode: String,
    pub tags: serde_json::Value,
    pub env: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssetAccountRow {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub os_username: String,
    pub secret_type: String,
    pub dek_id: Option<Uuid>,
    pub ciphertext: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PolicyRow {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub cedar_text: String,
    pub is_enabled: bool,
    pub version: i32,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CommandRuleRow {
    pub id: Uuid,
    pub name: String,
    pub pattern_type: String,
    pub pattern: String,
    pub action: String,
    pub apply_tags: serde_json::Value,
    pub is_enabled: bool,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub principal_type: String,
    pub sponsor_user_id: Option<Uuid>,
    pub asset_id: Uuid,
    pub asset_account_id: Option<Uuid>,
    pub os_username: String,
    pub protocol: String,
    pub client_source: String,
    pub client_ip: String,
    pub gateway_node_id: String,
    pub status: String,
    pub ai_risk_summary: Option<serde_json::Value>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub close_reason: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionCommandRow {
    pub id: Uuid,
    pub session_id: Uuid,
    pub executed_at: DateTime<Utc>,
    pub offset_ms: i64,
    pub channel_type: String,
    pub command_text: String,
    pub risk_action: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RecordingRow {
    pub session_id: Uuid,
    pub format: String,
    pub object_key: String,
    pub size_bytes: i64,
    pub duration_ms: i64,
    pub sha256_checksum: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditEventRow {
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

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentRow {
    pub id: Uuid,
    pub name: String,
    pub mode: String,
    pub allowed_cidrs: serde_json::Value,
    pub status: String,
    pub version: String,
    pub cert_fingerprint: String,
    pub auth_token_hash: Vec<u8>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentEnrollmentTokenRow {
    pub id: Uuid,
    pub token_hash: Vec<u8>,
    pub name_hint: String,
    pub mode: String,
    pub allowed_cidrs: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub used_by_agent_id: Option<Uuid>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AccessRequestRow {
    pub id: Uuid,
    pub requester_id: Uuid,
    pub asset_id: Uuid,
    pub asset_account_id: Option<Uuid>,
    pub os_username: String,
    pub action: String,
    pub reason: String,
    pub duration_mins: i32,
    pub status: String,
    pub approver_id: Option<Uuid>,
    pub decision_note: String,
    pub approved_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebhookChannelRow {
    pub id: Uuid,
    pub name: String,
    pub provider: String,
    pub webhook_url_enc: Vec<u8>,
    pub webhook_nonce: Vec<u8>,
    pub webhook_dek_id: Uuid,
    pub signing_secret_enc: Option<Vec<u8>>,
    pub signing_nonce: Option<Vec<u8>>,
    pub signing_dek_id: Option<Uuid>,
    pub is_enabled: bool,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct McpTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub sponsor_user_id: Uuid,
    pub name: String,
    pub token_hash: Vec<u8>,
    pub allowed_tools: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct McpApprovalRequestRow {
    pub id: Uuid,
    pub mcp_token_id: Uuid,
    pub agent_user_id: Uuid,
    pub sponsor_user_id: Uuid,
    pub asset_id: Uuid,
    pub os_username: String,
    pub command_text: String,
    pub rationale: String,
    pub status: String,
    pub decided_by: Option<Uuid>,
    pub decision_note: String,
    pub decided_at: Option<DateTime<Utc>>,
    pub executed_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebAuthnCredentialRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_id: Vec<u8>,
    pub passkey_json: serde_json::Value,
    pub label: String,
    pub sign_count: i64,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Unified typed repository facade over PostgreSQL.
#[derive(Debug, Clone)]
pub struct PicketRepo {
    pool: PgPool,
}

/// Parameters for appending an immutable audit event.
#[derive(Debug, Clone)]
pub struct NewAuditEvent<'a> {
    pub actor_id: Option<Uuid>,
    pub event_type: &'a str,
    pub target_type: &'a str,
    pub target_id: Option<&'a str>,
    pub client_ip: Option<&'a str>,
    pub decision: &'a str,
    pub detail: serde_json::Value,
}

impl PicketRepo {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn insert_audit_event(&self, event: NewAuditEvent<'_>) -> Result<(), AppError> {
        let id = picket_core::new_id_v7();
        sqlx::query(
            "INSERT INTO audit_events \
             (id, actor_id, event_type, target_type, target_id, client_ip, decision, detail) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(event.actor_id)
        .bind(event.event_type)
        .bind(event.target_type)
        .bind(event.target_id)
        .bind(event.client_ip)
        .bind(event.decision)
        .bind(event.detail)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to insert audit event: {e}")))?;
        Ok(())
    }

    pub async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRow>, AppError> {
        sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to query user: {e}")))
    }

    pub async fn find_user_by_id(&self, id: Uuid) -> Result<Option<UserRow>, AppError> {
        sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to query user by id: {e}")))
    }

    pub async fn list_user_groups_for_user(&self, user_id: Uuid) -> Result<Vec<String>, AppError> {
        sqlx::query_scalar::<_, String>(
            "SELECT g.name FROM user_groups g \
             INNER JOIN user_group_members m ON m.group_id = g.id \
             WHERE m.user_id = $1 ORDER BY g.name ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list groups for user: {e}")))
    }

    pub async fn find_asset_by_name(&self, name: &str) -> Result<Option<AssetRow>, AppError> {
        sqlx::query_as::<_, AssetRow>("SELECT * FROM assets WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to query asset by name: {e}")))
    }

    pub async fn find_asset_by_id(&self, id: Uuid) -> Result<Option<AssetRow>, AppError> {
        sqlx::query_as::<_, AssetRow>("SELECT * FROM assets WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to query asset by id: {e}")))
    }

    pub async fn find_asset_account(
        &self,
        asset_id: Uuid,
        os_username: &str,
    ) -> Result<Option<AssetAccountRow>, AppError> {
        sqlx::query_as::<_, AssetAccountRow>(
            "SELECT * FROM asset_accounts WHERE asset_id = $1 AND os_username = $2",
        )
        .bind(asset_id)
        .bind(os_username)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to query asset account: {e}")))
    }

    pub async fn find_asset_account_by_id(
        &self,
        account_id: Uuid,
    ) -> Result<Option<AssetAccountRow>, AppError> {
        sqlx::query_as::<_, AssetAccountRow>("SELECT * FROM asset_accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to query asset account by id: {e}")))
    }

    pub async fn list_asset_accounts_for_asset(
        &self,
        asset_id: Uuid,
    ) -> Result<Vec<AssetAccountRow>, AppError> {
        sqlx::query_as::<_, AssetAccountRow>(
            "SELECT * FROM asset_accounts WHERE asset_id = $1 ORDER BY os_username ASC",
        )
        .bind(asset_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list asset accounts for asset: {e}")))
    }

    pub async fn list_asset_group_names_for_asset(
        &self,
        asset_id: Uuid,
    ) -> Result<Vec<String>, AppError> {
        sqlx::query_scalar::<_, String>(
            "SELECT g.name FROM asset_groups g \
             INNER JOIN asset_group_members m ON m.group_id = g.id \
             WHERE m.asset_id = $1 \
             ORDER BY g.name ASC",
        )
        .bind(asset_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list asset groups for asset: {e}")))
    }

    pub async fn list_enabled_policies(&self) -> Result<Vec<PolicyRow>, AppError> {
        sqlx::query_as::<_, PolicyRow>(
            "SELECT * FROM policies WHERE is_enabled = TRUE ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list enabled policies: {e}")))
    }

    pub async fn list_enabled_command_rules(&self) -> Result<Vec<CommandRuleRow>, AppError> {
        sqlx::query_as::<_, CommandRuleRow>(
            "SELECT * FROM command_rules WHERE is_enabled = TRUE ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list enabled command rules: {e}")))
    }

    pub async fn create_session(&self, row: &SessionRow) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO sessions \
             (id, user_id, principal_type, sponsor_user_id, asset_id, asset_account_id, \
              os_username, protocol, client_source, client_ip, gateway_node_id, status, started_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(row.id)
        .bind(row.user_id)
        .bind(&row.principal_type)
        .bind(row.sponsor_user_id)
        .bind(row.asset_id)
        .bind(row.asset_account_id)
        .bind(&row.os_username)
        .bind(&row.protocol)
        .bind(&row.client_source)
        .bind(&row.client_ip)
        .bind(&row.gateway_node_id)
        .bind(&row.status)
        .bind(row.started_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to create session: {e}")))?;
        Ok(())
    }

    pub async fn close_session(
        &self,
        session_id: Uuid,
        status: &str,
        close_reason: &str,
    ) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE sessions SET status = $2, ended_at = NOW(), close_reason = $3 WHERE id = $1",
        )
        .bind(session_id)
        .bind(status)
        .bind(close_reason)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to close session: {e}")))?;
        Ok(())
    }

    pub async fn insert_recording(&self, row: &RecordingRow) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO recordings \
             (session_id, format, object_key, size_bytes, duration_ms, sha256_checksum) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (session_id) DO UPDATE SET \
             object_key = EXCLUDED.object_key, \
             size_bytes = EXCLUDED.size_bytes, \
             duration_ms = EXCLUDED.duration_ms, \
             sha256_checksum = EXCLUDED.sha256_checksum",
        )
        .bind(row.session_id)
        .bind(&row.format)
        .bind(&row.object_key)
        .bind(row.size_bytes)
        .bind(row.duration_ms)
        .bind(&row.sha256_checksum)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to save recording metadata: {e}")))?;
        Ok(())
    }

    pub async fn batch_insert_session_commands(
        &self,
        commands: &[SessionCommandRow],
    ) -> Result<(), AppError> {
        if commands.is_empty() {
            return Ok(());
        }
        let ids: Vec<Uuid> = commands.iter().map(|c| c.id).collect();
        let session_ids: Vec<Uuid> = commands.iter().map(|c| c.session_id).collect();
        let executed_ats: Vec<DateTime<Utc>> = commands.iter().map(|c| c.executed_at).collect();
        let offset_ms: Vec<i64> = commands.iter().map(|c| c.offset_ms).collect();
        let channels: Vec<&str> = commands.iter().map(|c| c.channel_type.as_str()).collect();
        let texts: Vec<&str> = commands.iter().map(|c| c.command_text.as_str()).collect();
        let actions: Vec<&str> = commands.iter().map(|c| c.risk_action.as_str()).collect();

        sqlx::query(
            "INSERT INTO session_commands \
             (id, session_id, executed_at, offset_ms, channel_type, command_text, risk_action) \
             SELECT * FROM UNNEST($1::uuid[], $2::uuid[], $3::timestamptz[], $4::bigint[], $5::text[], $6::text[], $7::text[])",
        )
        .bind(&ids)
        .bind(&session_ids)
        .bind(&executed_ats)
        .bind(&offset_ms)
        .bind(&channels)
        .bind(&texts)
        .bind(&actions)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to batch insert session commands: {e}")))?;
        Ok(())
    }

    /// Check whether `user_id` currently holds a live, approved, unexpired JIT access ticket
    /// for `(asset_id, os_username, action)`.
    pub async fn has_active_jit_ticket(
        &self,
        user_id: Uuid,
        asset_id: Uuid,
        os_username: &str,
        action: &str,
    ) -> Result<bool, AppError> {
        let allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                SELECT 1 FROM access_requests \
                WHERE requester_id = $1 \
                  AND asset_id = $2 \
                  AND os_username = $3 \
                  AND action = $4 \
                  AND status = 'approved' \
                  AND expires_at > NOW() \
             )",
        )
        .bind(user_id)
        .bind(asset_id)
        .bind(os_username)
        .bind(action)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to check active JIT ticket: {e}")))?;
        Ok(allowed)
    }
}
