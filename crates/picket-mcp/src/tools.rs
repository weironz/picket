use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use picket_api_types::{McpApprovalDto, McpApprovalStatus};
use picket_audit::{CommandRiskMatcher, RiskDisposition};
use picket_core::{AppError, new_id_v7};
use picket_db::{
    AssetAccountRow, AssetRow, McpApprovalRequestRow, NewAuditEvent, PgPool, PicketRepo,
    SessionCommandRow, SessionRow, UserRow,
};
use picket_gateway_ssh::UpstreamConnector;
use picket_policy::{EvalContext, EvalPrincipal, EvalResource, PolicyEvaluator};
use serde::Serialize;
use tokio::time::timeout;
use uuid::Uuid;

use crate::token::{AuthenticatedMcpToken, McpTokenService};

/// Allowlist of safe read-only base diagnostics commands permitted by `ssh_exec_readonly`.
const READONLY_SINGLE_BINARIES: &[&str] = &[
    "uname",
    "whoami",
    "hostname",
    "uptime",
    "date",
    "id",
    "df",
    "free",
    "ps",
    "ls",
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "rg",
    "wc",
    "sort",
    "uniq",
    "nvidia-smi",
    "ss",
    "netstat",
    "journalctl",
    "dmesg",
    "lscpu",
    "lsblk",
    "env",
    "pwd",
    "echo",
];

const READONLY_COMPOUND_PREFIXES: &[&str] = &[
    "systemctl status",
    "systemctl is-active",
    "docker ps",
    "docker logs",
    "docker stats --no-stream",
    "kubectl get",
    "kubectl describe",
    "kubectl logs",
    "ip addr",
    "ip route",
    "ip link",
    "top -bn1",
];

#[derive(Debug, Serialize)]
pub struct AuthorizedAssetEntry {
    pub asset_id: Uuid,
    pub name: String,
    pub env: String,
    pub host: String,
    pub port: i32,
    pub os_usernames: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SshExecToolOutput {
    pub status: String,
    pub session_id: Uuid,
    pub asset_name: String,
    pub os_username: String,
    pub command: String,
    pub exit_code: Option<u32>,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Serialize)]
pub struct WriteApprovalPendingOutput {
    pub status: String,
    pub approval_id: Uuid,
    pub asset_name: String,
    pub os_username: String,
    pub command: String,
    pub expires_at: DateTime<Utc>,
    pub message: String,
}

/// Parameters for an audited, human-approved MCP write command execution.
#[derive(Debug, Clone)]
pub struct SshWriteParams<'a> {
    pub asset_name: &'a str,
    pub os_username: &'a str,
    pub command: &'a str,
    pub rationale: &'a str,
    pub approval_id: Option<Uuid>,
    pub client_ip: &'a str,
}

#[derive(Debug, sqlx::FromRow)]
struct JoinedMcpApprovalRow {
    id: Uuid,
    mcp_token_id: Uuid,
    agent_user_id: Uuid,
    agent_username: String,
    sponsor_user_id: Uuid,
    sponsor_username: String,
    asset_id: Uuid,
    asset_name: String,
    os_username: String,
    command_text: String,
    rationale: String,
    status: String,
    decided_by: Option<Uuid>,
    decision_note: String,
    decided_at: Option<DateTime<Utc>>,
    executed_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

/// Core PAM for AI execution engine backing `/api/v1/mcp` and human-in-the-loop write approvals.
#[derive(Clone)]
pub struct McpGatewayService {
    node_id: String,
    pool: PgPool,
    repo: PicketRepo,
    tokens: McpTokenService,
    policy: PolicyEvaluator,
    risk_matcher: CommandRiskMatcher,
    upstream: UpstreamConnector,
}

impl McpGatewayService {
    #[must_use]
    pub fn new(
        node_id: String,
        pool: PgPool,
        repo: PicketRepo,
        policy: PolicyEvaluator,
        risk_matcher: CommandRiskMatcher,
        upstream: UpstreamConnector,
    ) -> Self {
        let tokens = McpTokenService::new(pool.clone(), repo.clone());
        Self {
            node_id,
            pool,
            repo,
            tokens,
            policy,
            risk_matcher,
            upstream,
        }
    }

    #[must_use]
    pub const fn tokens(&self) -> &McpTokenService {
        &self.tokens
    }

    /// MCP tool `list_authorized_assets`: return only assets & OS accounts permitted by Cedar `mcp:read`.
    pub async fn list_authorized_assets(
        &self,
        auth: &AuthenticatedMcpToken,
        client_ip: &str,
    ) -> Result<Vec<AuthorizedAssetEntry>, AppError> {
        ensure_tool_allowed(auth, "list_authorized_assets")?;

        let assets = sqlx::query_as::<_, AssetRow>("SELECT * FROM assets ORDER BY env, name")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to list assets for MCP: {e}")))?;
        let accounts = sqlx::query_as::<_, AssetAccountRow>(
            "SELECT * FROM asset_accounts ORDER BY os_username",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list asset accounts for MCP: {e}")))?;

        let mut accounts_by_asset: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
        for acc in accounts {
            accounts_by_asset
                .entry(acc.asset_id)
                .or_default()
                .push(acc.os_username);
        }

        let mut authorized = Vec::new();
        for asset in assets {
            let candidates = accounts_by_asset.remove(&asset.id).unwrap_or_default();
            let mut permitted_users = Vec::new();
            for os_user in candidates {
                if self
                    .authorize_mcp(auth, &asset, &os_user, "mcp:read", client_ip)
                    .await?
                {
                    permitted_users.push(os_user);
                }
            }
            if !permitted_users.is_empty() {
                authorized.push(AuthorizedAssetEntry {
                    asset_id: asset.id,
                    name: asset.name,
                    env: asset.env,
                    host: asset.host,
                    port: asset.port,
                    os_usernames: permitted_users,
                });
            }
        }
        Ok(authorized)
    }

    /// MCP tool `ssh_exec_readonly`: deterministic Cedar + read-only allowlist + risk matcher + full audit.
    pub async fn ssh_exec_readonly(
        &self,
        auth: &AuthenticatedMcpToken,
        asset_name: &str,
        os_username: &str,
        command: &str,
        client_ip: &str,
    ) -> Result<SshExecToolOutput, AppError> {
        ensure_tool_allowed(auth, "ssh_exec_readonly")?;
        let (asset, account) = self.resolve_asset_account(asset_name, os_username).await?;

        if !self
            .authorize_mcp(auth, &asset, &account.os_username, "mcp:read", client_ip)
            .await?
        {
            return Err(AppError::Forbidden(format!(
                "Cedar policy denied mcp:read on '{}@{}' for AI agent '{}'",
                account.os_username, asset.name, auth.agent_user.username
            )));
        }

        // 1. Deterministic high-risk command blocker (never bypassable).
        self.enforce_command_risk(auth, &asset, command, client_ip)
            .await?;

        // 2. Deterministic read-only command allowlist guard.
        validate_readonly_command(command)?;

        self.execute_audited_ssh(auth, &asset, &account, command, "mcp_readonly", client_ip)
            .await
    }

    /// MCP tool `ssh_exec_write`: enforces Cedar `mcp:write` + risk blocker + mandatory Human-in-the-Loop approval.
    pub async fn ssh_exec_write(
        &self,
        auth: &AuthenticatedMcpToken,
        params: SshWriteParams<'_>,
    ) -> Result<serde_json::Value, AppError> {
        let SshWriteParams {
            asset_name,
            os_username,
            command,
            rationale,
            approval_id,
            client_ip,
        } = params;
        ensure_tool_allowed(auth, "ssh_exec_write")?;
        let cmd = command.trim();
        if cmd.is_empty() {
            return Err(AppError::BadRequest("command must not be empty".into()));
        }
        let (asset, account) = self.resolve_asset_account(asset_name, os_username).await?;

        if !self
            .authorize_mcp(auth, &asset, &account.os_username, "mcp:write", client_ip)
            .await?
        {
            return Err(AppError::Forbidden(format!(
                "Cedar policy denied mcp:write on '{}@{}' for AI agent '{}'",
                account.os_username, asset.name, auth.agent_user.username
            )));
        }

        // Even write commands cannot bypass Block-level catastrophic command rules!
        self.enforce_command_risk(auth, &asset, cmd, client_ip)
            .await?;

        match approval_id {
            None => {
                let id = new_id_v7();
                let expires_at = Utc::now() + ChronoDuration::minutes(30);
                sqlx::query(
                    "INSERT INTO mcp_approval_requests \
                     (id, mcp_token_id, agent_user_id, sponsor_user_id, asset_id, \
                      os_username, command_text, rationale, status, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9)",
                )
                .bind(id)
                .bind(auth.token_id)
                .bind(auth.agent_user.id)
                .bind(auth.sponsor_user.id)
                .bind(asset.id)
                .bind(&account.os_username)
                .bind(cmd)
                .bind(rationale.trim())
                .bind(expires_at)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    AppError::Storage(format!("failed to create MCP write approval request: {e}"))
                })?;

                let _ = self
                    .repo
                    .insert_audit_event(NewAuditEvent {
                        actor_id: Some(auth.agent_user.id),
                        event_type: "mcp.write_approval_requested",
                        target_type: "asset",
                        target_id: Some(&asset.name),
                        client_ip: Some(client_ip),
                        decision: "pending",
                        detail: serde_json::json!({
                            "approval_id": id,
                            "sponsor_user_id": auth.sponsor_user.id,
                            "os_username": account.os_username,
                            "command": cmd,
                            "rationale": rationale.trim(),
                        }),
                    })
                    .await;

                serde_json::to_value(WriteApprovalPendingOutput {
                    status: "pending_approval".into(),
                    approval_id: id,
                    asset_name: asset.name,
                    os_username: account.os_username,
                    command: cmd.to_owned(),
                    expires_at,
                    message: format!(
                        "Write command queued for human-in-the-loop approval (approval_id={id}). Ask sponsor '{}' or an administrator to approve in Picket Console (/mcp), then re-invoke ssh_exec_write with approval_id.",
                        auth.sponsor_user.username
                    ),
                })
                .map_err(|e| AppError::Internal(format!("serialize pending output: {e}")))
            }
            Some(aid) => {
                // Atomically consume an approved human-in-the-loop write request matching exact target & command!
                let claimed = sqlx::query_as::<_, McpApprovalRequestRow>(
                    "UPDATE mcp_approval_requests \
                     SET status = 'executed', executed_at = NOW() \
                     WHERE id = $1 \
                       AND mcp_token_id = $2 \
                       AND asset_id = $3 \
                       AND os_username = $4 \
                       AND command_text = $5 \
                       AND status = 'approved' \
                       AND expires_at > NOW() \
                     RETURNING *",
                )
                .bind(aid)
                .bind(auth.token_id)
                .bind(asset.id)
                .bind(&account.os_username)
                .bind(cmd)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    AppError::Storage(format!("failed to claim MCP write approval: {e}"))
                })?;

                if claimed.is_none() {
                    return Err(AppError::Forbidden(format!(
                        "approval_id '{aid}' is not approved, expired, already executed, or does not match the exact target/command"
                    )));
                }

                let output = self
                    .execute_audited_ssh(auth, &asset, &account, cmd, "mcp_write", client_ip)
                    .await?;
                serde_json::to_value(output)
                    .map_err(|e| AppError::Internal(format!("serialize write output: {e}")))
            }
        }
    }

    pub async fn list_approvals(&self, viewer: &UserRow) -> Result<Vec<McpApprovalDto>, AppError> {
        let _ = sqlx::query(
            "UPDATE mcp_approval_requests SET status = 'expired' \
             WHERE status IN ('pending', 'approved') AND expires_at <= NOW()",
        )
        .execute(&self.pool)
        .await;

        let is_privileged = matches!(viewer.role.as_str(), "admin" | "auditor");
        let rows = sqlx::query_as::<_, JoinedMcpApprovalRow>(
            "SELECT r.id, r.mcp_token_id, r.agent_user_id, au.username AS agent_username, \
                    r.sponsor_user_id, su.username AS sponsor_username, \
                    r.asset_id, a.name AS asset_name, r.os_username, r.command_text, \
                    r.rationale, r.status, r.decided_by, r.decision_note, \
                    r.decided_at, r.executed_at, r.expires_at, r.created_at \
             FROM mcp_approval_requests r \
             JOIN users au ON au.id = r.agent_user_id \
             JOIN users su ON su.id = r.sponsor_user_id \
             JOIN assets a ON a.id = r.asset_id \
             WHERE ($1 OR r.sponsor_user_id = $2) \
             ORDER BY r.created_at DESC \
             LIMIT 200",
        )
        .bind(is_privileged)
        .bind(viewer.id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list MCP approvals: {e}")))?;

        Ok(rows.into_iter().map(joined_approval_to_dto).collect())
    }

    pub async fn decide_approval(
        &self,
        decider: &UserRow,
        approval_id: Uuid,
        approve: bool,
        note: &str,
        client_ip: &str,
    ) -> Result<McpApprovalDto, AppError> {
        let is_admin = decider.role == "admin";
        let target_status = if approve { "approved" } else { "denied" };
        let updated = sqlx::query_as::<_, McpApprovalRequestRow>(
            "UPDATE mcp_approval_requests \
             SET status = $2, decided_by = $3, decision_note = $4, decided_at = NOW() \
             WHERE id = $1 AND status = 'pending' AND expires_at > NOW() \
               AND ($5 OR sponsor_user_id = $3) \
             RETURNING *",
        )
        .bind(approval_id)
        .bind(target_status)
        .bind(decider.id)
        .bind(note.trim())
        .bind(is_admin)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to update MCP approval: {e}")))?;

        if updated.is_none() {
            return Err(AppError::Conflict(
                "MCP write approval is not found, expired, already decided, or caller lacks sponsor/admin role".into(),
            ));
        }

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(decider.id),
                event_type: if approve {
                    "mcp.write_approved"
                } else {
                    "mcp.write_denied"
                },
                target_type: "mcp_approval_request",
                target_id: Some(&approval_id.to_string()),
                client_ip: Some(client_ip),
                decision: if approve { "allow" } else { "deny" },
                detail: serde_json::json!({ "note": note.trim() }),
            })
            .await;

        let row = sqlx::query_as::<_, JoinedMcpApprovalRow>(
            "SELECT r.id, r.mcp_token_id, r.agent_user_id, au.username AS agent_username, \
                    r.sponsor_user_id, su.username AS sponsor_username, \
                    r.asset_id, a.name AS asset_name, r.os_username, r.command_text, \
                    r.rationale, r.status, r.decided_by, r.decision_note, \
                    r.decided_at, r.executed_at, r.expires_at, r.created_at \
             FROM mcp_approval_requests r \
             JOIN users au ON au.id = r.agent_user_id \
             JOIN users su ON su.id = r.sponsor_user_id \
             JOIN assets a ON a.id = r.asset_id \
             WHERE r.id = $1",
        )
        .bind(approval_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to reload MCP approval: {e}")))?;

        Ok(joined_approval_to_dto(row))
    }

    async fn resolve_asset_account(
        &self,
        asset_name: &str,
        os_username: &str,
    ) -> Result<(AssetRow, AssetAccountRow), AppError> {
        let asset = self
            .repo
            .find_asset_by_name(asset_name.trim())
            .await?
            .ok_or_else(|| AppError::NotFound(format!("asset '{asset_name}' not found")))?;
        let account = self
            .repo
            .find_asset_account(asset.id, os_username.trim())
            .await?
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "account '{os_username}' not found on asset '{}'",
                    asset.name
                ))
            })?;
        Ok((asset, account))
    }

    async fn authorize_mcp(
        &self,
        auth: &AuthenticatedMcpToken,
        asset: &AssetRow,
        os_username: &str,
        action: &str,
        client_ip: &str,
    ) -> Result<bool, AppError> {
        let tags: BTreeMap<String, String> =
            serde_json::from_value(asset.tags.clone()).unwrap_or_default();
        let has_approved_ticket = self
            .repo
            .has_active_jit_ticket(auth.agent_user.id, asset.id, os_username, action)
            .await?;
        let decision = self
            .policy
            .authorize(
                &EvalPrincipal {
                    id: auth.agent_user.id,
                    username: auth.agent_user.username.clone(),
                    principal_type: auth.agent_user.principal_type.clone(),
                    role: auth.agent_user.role.clone(),
                    groups: auth.agent_groups.clone(),
                },
                action,
                &EvalResource {
                    asset_id: asset.id,
                    asset_name: asset.name.clone(),
                    env: asset.env.clone(),
                    protocol: asset.protocol.clone(),
                    os_account: os_username.to_owned(),
                    tags,
                },
                &EvalContext {
                    client_ip: client_ip.to_owned(),
                    mfa_verified: false,
                    local_hour: i64::from(Utc::now().hour()),
                    has_approved_ticket,
                },
            )
            .await?;
        Ok(decision.is_allowed())
    }

    async fn enforce_command_risk(
        &self,
        auth: &AuthenticatedMcpToken,
        asset: &AssetRow,
        command: &str,
        client_ip: &str,
    ) -> Result<(), AppError> {
        let eval = self.risk_matcher.evaluate(command).await;
        if eval.disposition >= RiskDisposition::Block {
            let rule_name = eval.matched_rule.unwrap_or_else(|| "risk_policy".into());
            let _ = self
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: Some(auth.agent_user.id),
                    event_type: "mcp.command_blocked",
                    target_type: "asset",
                    target_id: Some(&asset.name),
                    client_ip: Some(client_ip),
                    decision: "deny",
                    detail: serde_json::json!({
                        "sponsor_user_id": auth.sponsor_user.id,
                        "command": command,
                        "rule": rule_name,
                    }),
                })
                .await;
            return Err(AppError::Forbidden(format!(
                "command deterministically blocked by risk rule '{rule_name}'"
            )));
        }
        Ok(())
    }

    async fn execute_audited_ssh(
        &self,
        auth: &AuthenticatedMcpToken,
        asset: &AssetRow,
        account: &AssetAccountRow,
        command: &str,
        channel_type: &str,
        client_ip: &str,
    ) -> Result<SshExecToolOutput, AppError> {
        let session_id = new_id_v7();
        let started_at = Utc::now();
        self.repo
            .create_session(&SessionRow {
                id: session_id,
                user_id: auth.agent_user.id,
                principal_type: "ai_agent".into(),
                sponsor_user_id: Some(auth.sponsor_user.id),
                asset_id: asset.id,
                asset_account_id: Some(account.id),
                os_username: account.os_username.clone(),
                protocol: "ssh".into(),
                client_source: "mcp_agent".into(),
                client_ip: client_ip.to_owned(),
                gateway_node_id: self.node_id.clone(),
                status: "active".into(),
                ai_risk_summary: None,
                started_at,
                ended_at: None,
                close_reason: None,
            })
            .await?;

        let exec_result = self
            .run_ssh_exec(
                session_id,
                &auth.agent_user.username,
                asset,
                account,
                command,
            )
            .await;

        let risk_eval = self.risk_matcher.evaluate(command).await;
        let _ = self
            .repo
            .batch_insert_session_commands(&[SessionCommandRow {
                id: new_id_v7(),
                session_id,
                executed_at: Utc::now(),
                offset_ms: 0,
                channel_type: channel_type.to_owned(),
                command_text: command.to_owned(),
                risk_action: risk_eval.disposition.as_str().to_owned(),
            }])
            .await;

        match exec_result {
            Ok((exit_code, stdout, stderr)) => {
                let _ = self
                    .repo
                    .close_session(session_id, "closed", "mcp_exec_completed")
                    .await;
                Ok(SshExecToolOutput {
                    status: "executed".into(),
                    session_id,
                    asset_name: asset.name.clone(),
                    os_username: account.os_username.clone(),
                    command: command.to_owned(),
                    exit_code,
                    stdout,
                    stderr,
                })
            }
            Err(err) => {
                let _ = self
                    .repo
                    .close_session(session_id, "error", &err.to_string())
                    .await;
                Err(err)
            }
        }
    }

    async fn run_ssh_exec(
        &self,
        session_id: Uuid,
        actor_username: &str,
        asset: &AssetRow,
        account: &AssetAccountRow,
        command: &str,
    ) -> Result<(Option<u32>, String, String), AppError> {
        let handle = self
            .upstream
            .connect_and_authenticate(session_id, actor_username, asset, account, false)
            .await?;
        let mut ch = handle
            .channel_open_session()
            .await
            .map_err(|e| AppError::Protocol(format!("failed to open MCP SSH channel: {e}")))?;
        ch.exec(true, command)
            .await
            .map_err(|e| AppError::Protocol(format!("failed to exec MCP SSH command: {e}")))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        const MAX_OUTPUT_BYTES: usize = 128 * 1024;

        let read_res = timeout(Duration::from_secs(30), async {
            while let Some(msg) = ch.wait().await {
                match msg {
                    russh::ChannelMsg::Data { data } => {
                        if stdout.len() < MAX_OUTPUT_BYTES {
                            let take = (MAX_OUTPUT_BYTES - stdout.len()).min(data.len());
                            stdout.extend_from_slice(&data[..take]);
                        }
                    }
                    russh::ChannelMsg::ExtendedData { data, .. } => {
                        if stderr.len() < MAX_OUTPUT_BYTES {
                            let take = (MAX_OUTPUT_BYTES - stderr.len()).min(data.len());
                            stderr.extend_from_slice(&data[..take]);
                        }
                    }
                    russh::ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(exit_status);
                    }
                    russh::ChannelMsg::Eof | russh::ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await;

        if read_res.is_err() {
            return Err(AppError::Protocol(
                "MCP SSH command execution timed out after 30s".into(),
            ));
        }

        Ok((
            exit_code,
            String::from_utf8_lossy(&stdout).to_string(),
            String::from_utf8_lossy(&stderr).to_string(),
        ))
    }
}

/// Deterministic read-only command allowlist validator (blocks shell chaining, redirects, subshells, and mutating binaries).
pub fn validate_readonly_command(command: &str) -> Result<(), AppError> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("command must not be empty".into()));
    }
    for forbidden in [";", "&&", "||", ">", "<", "`", "$(", "\n", "\r"] {
        if trimmed.contains(forbidden) {
            return Err(AppError::Forbidden(format!(
                "read-only MCP guard rejected shell metacharacter '{forbidden}'"
            )));
        }
    }

    for stage in trimmed.split('|') {
        let stage = stage.trim();
        if stage.is_empty() {
            return Err(AppError::Forbidden(
                "empty pipeline stage rejected by read-only MCP guard".into(),
            ));
        }
        let compound_ok = READONLY_COMPOUND_PREFIXES
            .iter()
            .any(|prefix| stage == *prefix || stage.starts_with(&format!("{prefix} ")));
        if compound_ok {
            continue;
        }
        let first_token = stage.split_whitespace().next().unwrap_or("");
        if !READONLY_SINGLE_BINARIES.contains(&first_token) {
            return Err(AppError::Forbidden(format!(
                "command '{first_token}' is not in the read-only diagnostics allowlist; use ssh_exec_write with human approval"
            )));
        }
    }
    Ok(())
}

fn ensure_tool_allowed(auth: &AuthenticatedMcpToken, tool: &str) -> Result<(), AppError> {
    if !auth.allowed_tools.iter().any(|t| t == tool) {
        return Err(AppError::Forbidden(format!(
            "MCP token is not authorized to invoke tool '{tool}'"
        )));
    }
    Ok(())
}

fn joined_approval_to_dto(row: JoinedMcpApprovalRow) -> McpApprovalDto {
    McpApprovalDto {
        id: row.id,
        mcp_token_id: row.mcp_token_id,
        agent_user_id: row.agent_user_id,
        agent_username: row.agent_username,
        sponsor_user_id: row.sponsor_user_id,
        sponsor_username: row.sponsor_username,
        asset_id: row.asset_id,
        asset_name: row.asset_name,
        os_username: row.os_username,
        command_text: row.command_text,
        rationale: row.rationale,
        status: match row.status.as_str() {
            "approved" => McpApprovalStatus::Approved,
            "denied" => McpApprovalStatus::Denied,
            "expired" => McpApprovalStatus::Expired,
            "executed" => McpApprovalStatus::Executed,
            _ => McpApprovalStatus::Pending,
        },
        decided_by: row.decided_by,
        decision_note: row.decision_note,
        decided_at: row.decided_at,
        executed_at: row.executed_at,
        expires_at: row.expires_at,
        created_at: row.created_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_guard_permits_safe_pipes_and_blocks_mutations() {
        assert!(validate_readonly_command("uname -a").is_ok());
        assert!(validate_readonly_command("ps aux | grep sshd | head -n 5").is_ok());
        assert!(validate_readonly_command("systemctl status sshd").is_ok());
        assert!(validate_readonly_command("rm -rf /").is_err());
        assert!(validate_readonly_command("uname -a; id").is_err());
        assert!(validate_readonly_command("cat /etc/hostname > /tmp/x").is_err());
        assert!(validate_readonly_command("echo $(whoami)").is_err());
    }
}
