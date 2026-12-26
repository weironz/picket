use chrono::{DateTime, Duration, Utc};
use picket_api_types::{CreateMcpTokenRequest, CreateMcpTokenResponse, McpTokenDto};
use picket_core::{AppError, new_id_v7};
use picket_db::{McpTokenRow, NewAuditEvent, PgPool, PicketRepo, UserRow};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const VALID_MCP_TOOLS: &[&str] = &[
    "list_authorized_assets",
    "ssh_exec_readonly",
    "ssh_exec_write",
];

#[derive(Debug, sqlx::FromRow)]
struct JoinedMcpTokenRow {
    id: Uuid,
    user_id: Uuid,
    agent_username: String,
    sponsor_user_id: Uuid,
    sponsor_username: String,
    name: String,
    allowed_tools: serde_json::Value,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

/// Verified AI Agent identity and human accountability sponsor extracted from an MCP Bearer token.
#[derive(Debug, Clone)]
pub struct AuthenticatedMcpToken {
    pub token_id: Uuid,
    pub agent_user: UserRow,
    pub agent_groups: Vec<String>,
    pub sponsor_user: UserRow,
    pub allowed_tools: Vec<String>,
}

/// Manages `pkt_mcp_...` AI Agent API tokens with mandatory human sponsor attribution (`sponsor_user_id`).
#[derive(Clone)]
pub struct McpTokenService {
    pool: PgPool,
    repo: PicketRepo,
}

impl McpTokenService {
    #[must_use]
    pub const fn new(pool: PgPool, repo: PicketRepo) -> Self {
        Self { pool, repo }
    }

    /// Issue a new MCP Bearer token bound to an `ai_agent` user and a human `sponsor_user_id`.
    pub async fn issue_token(
        &self,
        sponsor: &UserRow,
        req: &CreateMcpTokenRequest,
        client_ip: &str,
    ) -> Result<CreateMcpTokenResponse, AppError> {
        let token_name = req.name.trim();
        let agent_username = req.agent_username.trim();
        if token_name.is_empty() || agent_username.is_empty() {
            return Err(AppError::BadRequest(
                "token name and agent_username are required".into(),
            ));
        }

        let allowed_tools = normalize_tools(&req.allowed_tools)?;
        let ttl_days = req.ttl_days.clamp(1, 365);
        let expires_at = Utc::now() + Duration::days(i64::from(ttl_days));

        // Find or auto-provision the `ai_agent` principal bound to this human sponsor.
        let agent_user = match self.repo.find_user_by_username(agent_username).await? {
            Some(existing) => {
                if existing.principal_type != "ai_agent" {
                    return Err(AppError::BadRequest(format!(
                        "user '{agent_username}' exists with principal_type '{}' (expected 'ai_agent')",
                        existing.principal_type
                    )));
                }
                existing
            }
            None => {
                let agent_id = new_id_v7();
                sqlx::query_as::<_, UserRow>(
                    "INSERT INTO users \
                     (id, username, email, principal_type, sponsor_user_id, status, role) \
                     VALUES ($1, $2, NULL, 'ai_agent', $3, 'active', 'member') \
                     RETURNING *",
                )
                .bind(agent_id)
                .bind(agent_username)
                .bind(sponsor.id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| {
                    AppError::Storage(format!("failed to provision ai_agent principal: {e}"))
                })?
            }
        };

        let sponsor_id = agent_user.sponsor_user_id.unwrap_or(sponsor.id);
        let mut raw_bytes = [0u8; 32];
        rand::fill(&mut raw_bytes);
        let raw_token = format!("pkt_mcp_{}", hex::encode(raw_bytes));
        let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();

        let id = new_id_v7();
        let tools_json =
            serde_json::to_value(&allowed_tools).unwrap_or_else(|_| serde_json::json!([]));
        sqlx::query(
            "INSERT INTO mcp_tokens \
             (id, user_id, sponsor_user_id, name, token_hash, allowed_tools, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(agent_user.id)
        .bind(sponsor_id)
        .bind(token_name)
        .bind(&token_hash)
        .bind(&tools_json)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to create MCP token: {e}")))?;

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(sponsor.id),
                event_type: "mcp.token_issue",
                target_type: "mcp_token",
                target_id: Some(&id.to_string()),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "agent_username": agent_username,
                    "sponsor_user_id": sponsor_id,
                    "allowed_tools": allowed_tools,
                    "ttl_days": ttl_days,
                }),
            })
            .await;

        let token_info = self.get_token_dto(id).await?;
        Ok(CreateMcpTokenResponse {
            token_info,
            raw_token,
        })
    }

    /// Authenticate an incoming `Authorization: Bearer pkt_mcp_...` header.
    pub async fn authenticate_bearer(
        &self,
        raw_token: &str,
    ) -> Result<AuthenticatedMcpToken, AppError> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with("pkt_mcp_") {
            return Err(AppError::Unauthorized(
                "invalid MCP Bearer token prefix".into(),
            ));
        }
        let token_hash = Sha256::digest(trimmed.as_bytes()).to_vec();
        let row = sqlx::query_as::<_, McpTokenRow>(
            "SELECT * FROM mcp_tokens \
             WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to validate MCP token: {e}")))?
        .ok_or_else(|| {
            AppError::Unauthorized("MCP token is invalid, expired, or revoked".into())
        })?;

        let agent_user = self
            .repo
            .find_user_by_id(row.user_id)
            .await?
            .filter(|u| u.status == "active" && u.principal_type == "ai_agent")
            .ok_or_else(|| {
                AppError::Unauthorized("AI agent principal is disabled or invalid".into())
            })?;
        let sponsor_user = self
            .repo
            .find_user_by_id(row.sponsor_user_id)
            .await?
            .filter(|u| u.status == "active")
            .ok_or_else(|| {
                AppError::Unauthorized("human sponsor account is disabled or missing".into())
            })?;
        let agent_groups = self.repo.list_user_groups_for_user(agent_user.id).await?;
        let allowed_tools: Vec<String> =
            serde_json::from_value(row.allowed_tools).unwrap_or_default();

        let _ = sqlx::query("UPDATE mcp_tokens SET last_used_at = NOW() WHERE id = $1")
            .bind(row.id)
            .execute(&self.pool)
            .await;

        Ok(AuthenticatedMcpToken {
            token_id: row.id,
            agent_user,
            agent_groups,
            sponsor_user,
            allowed_tools,
        })
    }

    pub async fn list_tokens(&self, viewer: &UserRow) -> Result<Vec<McpTokenDto>, AppError> {
        let is_privileged = matches!(viewer.role.as_str(), "admin" | "auditor");
        let rows = sqlx::query_as::<_, JoinedMcpTokenRow>(
            "SELECT t.id, t.user_id, au.username AS agent_username, \
                    t.sponsor_user_id, su.username AS sponsor_username, \
                    t.name, t.allowed_tools, t.expires_at, t.revoked_at, \
                    t.last_used_at, t.created_at \
             FROM mcp_tokens t \
             JOIN users au ON au.id = t.user_id \
             JOIN users su ON su.id = t.sponsor_user_id \
             WHERE ($1 OR t.sponsor_user_id = $2) \
             ORDER BY t.created_at DESC",
        )
        .bind(is_privileged)
        .bind(viewer.id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list MCP tokens: {e}")))?;
        Ok(rows.into_iter().map(joined_to_dto).collect())
    }

    pub async fn revoke_token(
        &self,
        actor: &UserRow,
        token_id: Uuid,
        client_ip: &str,
    ) -> Result<(), AppError> {
        let is_admin = actor.role == "admin";
        let res = sqlx::query(
            "UPDATE mcp_tokens SET revoked_at = NOW() \
             WHERE id = $1 AND revoked_at IS NULL AND ($2 OR sponsor_user_id = $3)",
        )
        .bind(token_id)
        .bind(is_admin)
        .bind(actor.id)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to revoke MCP token: {e}")))?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound(
                "MCP token not found or already revoked".into(),
            ));
        }

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(actor.id),
                event_type: "mcp.token_revoke",
                target_type: "mcp_token",
                target_id: Some(&token_id.to_string()),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({}),
            })
            .await;
        Ok(())
    }

    async fn get_token_dto(&self, id: Uuid) -> Result<McpTokenDto, AppError> {
        let row = sqlx::query_as::<_, JoinedMcpTokenRow>(
            "SELECT t.id, t.user_id, au.username AS agent_username, \
                    t.sponsor_user_id, su.username AS sponsor_username, \
                    t.name, t.allowed_tools, t.expires_at, t.revoked_at, \
                    t.last_used_at, t.created_at \
             FROM mcp_tokens t \
             JOIN users au ON au.id = t.user_id \
             JOIN users su ON su.id = t.sponsor_user_id \
             WHERE t.id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to fetch MCP token DTO: {e}")))?;
        Ok(joined_to_dto(row))
    }
}

fn normalize_tools(requested: &[String]) -> Result<Vec<String>, AppError> {
    if requested.is_empty() {
        return Ok(vec![
            "list_authorized_assets".to_owned(),
            "ssh_exec_readonly".to_owned(),
        ]);
    }
    let mut out = Vec::new();
    for raw in requested {
        let tool = raw.trim();
        if !VALID_MCP_TOOLS.contains(&tool) {
            return Err(AppError::BadRequest(format!(
                "unsupported MCP tool '{tool}'"
            )));
        }
        if !out.iter().any(|existing: &String| existing == tool) {
            out.push(tool.to_owned());
        }
    }
    Ok(out)
}

fn joined_to_dto(row: JoinedMcpTokenRow) -> McpTokenDto {
    let allowed_tools: Vec<String> = serde_json::from_value(row.allowed_tools).unwrap_or_default();
    McpTokenDto {
        id: row.id,
        user_id: row.user_id,
        agent_username: row.agent_username,
        sponsor_user_id: row.sponsor_user_id,
        sponsor_username: row.sponsor_username,
        name: row.name,
        allowed_tools,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        last_used_at: row.last_used_at,
        created_at: row.created_at,
    }
}
