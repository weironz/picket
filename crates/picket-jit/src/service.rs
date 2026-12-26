use std::sync::Arc;

use chrono::{DateTime, Utc};
use picket_api_types::{AccessRequestDto, AccessRequestStatus, CreateAccessRequestPayload};
use picket_core::{AppError, ControlEvent, ControlEventBus, new_id_v7};
use picket_db::{AccessRequestRow, AssetRow, NewAuditEvent, PgPool, PicketRepo, UserRow};
use tracing::info;
use uuid::Uuid;

use crate::webhook::{JitWebhookEvent, WebhookNotifier};

const VALID_JIT_ACTIONS: &[&str] = &["ssh:connect", "sftp:read", "sftp:write", "ssh:port_forward"];

#[derive(Debug, sqlx::FromRow)]
struct JoinedAccessRequestRow {
    id: Uuid,
    requester_id: Uuid,
    requester_username: String,
    asset_id: Uuid,
    asset_name: String,
    asset_account_id: Option<Uuid>,
    os_username: String,
    action: String,
    reason: String,
    duration_mins: i32,
    status: String,
    approver_id: Option<Uuid>,
    approver_username: Option<String>,
    decision_note: String,
    approved_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

/// Just-In-Time (JIT) temporary privileged access workflow service.
#[derive(Clone)]
pub struct JitService {
    pool: PgPool,
    repo: PicketRepo,
    event_bus: Arc<dyn ControlEventBus>,
    webhooks: WebhookNotifier,
}

impl JitService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        repo: PicketRepo,
        event_bus: Arc<dyn ControlEventBus>,
        webhooks: WebhookNotifier,
    ) -> Self {
        Self {
            pool,
            repo,
            event_bus,
            webhooks,
        }
    }

    #[must_use]
    pub const fn webhooks(&self) -> &WebhookNotifier {
        &self.webhooks
    }

    /// Submit a new JIT temporary access request (`status = 'pending'`).
    pub async fn submit_request(
        &self,
        requester: &UserRow,
        req: &CreateAccessRequestPayload,
        client_ip: &str,
    ) -> Result<AccessRequestDto, AppError> {
        let os_username = req.os_username.trim();
        let action = req.action.trim();
        let reason = req.reason.trim();
        if os_username.is_empty() || reason.is_empty() {
            return Err(AppError::BadRequest(
                "os_username and reason are required for JIT requests".into(),
            ));
        }
        if !VALID_JIT_ACTIONS.contains(&action) {
            return Err(AppError::BadRequest(format!(
                "unsupported JIT action '{action}'"
            )));
        }
        if !(5..=1440).contains(&req.duration_mins) {
            return Err(AppError::BadRequest(
                "duration_mins must be between 5 and 1440 minutes".into(),
            ));
        }

        let asset = sqlx::query_as::<_, AssetRow>("SELECT * FROM assets WHERE id = $1")
            .bind(req.asset_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to load asset: {e}")))?
            .ok_or_else(|| AppError::NotFound("target asset not found".into()))?;

        let account = self
            .repo
            .find_asset_account(asset.id, os_username)
            .await?
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "account '{os_username}' not found on asset '{}'",
                    asset.name
                ))
            })?;

        let id = new_id_v7();
        sqlx::query(
            "INSERT INTO access_requests \
             (id, requester_id, asset_id, asset_account_id, os_username, action, reason, duration_mins, status) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')",
        )
        .bind(id)
        .bind(requester.id)
        .bind(asset.id)
        .bind(account.id)
        .bind(os_username)
        .bind(action)
        .bind(reason)
        .bind(req.duration_mins)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to create JIT access request: {e}")))?;

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(requester.id),
                event_type: "jit.request",
                target_type: "access_request",
                target_id: Some(&id.to_string()),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "asset_id": asset.id,
                    "asset_name": asset.name,
                    "os_username": os_username,
                    "action": action,
                    "duration_mins": req.duration_mins,
                    "reason": reason,
                }),
            })
            .await;

        let dto = self.get_request_dto(id).await?;
        self.webhooks
            .spawn_notify(dto_to_webhook_event("jit.requested", &dto));
        Ok(dto)
    }

    /// List JIT requests (admins/auditors see all; regular members see only their own).
    pub async fn list_requests(
        &self,
        viewer: &UserRow,
        status_filter: Option<&str>,
    ) -> Result<Vec<AccessRequestDto>, AppError> {
        let _ = self.expire_overdue_requests().await;

        let is_privileged = matches!(viewer.role.as_str(), "admin" | "auditor");
        let rows = sqlx::query_as::<_, JoinedAccessRequestRow>(
            "SELECT ar.id, ar.requester_id, ru.username AS requester_username, \
                    ar.asset_id, a.name AS asset_name, ar.asset_account_id, \
                    ar.os_username, ar.action, ar.reason, ar.duration_mins, ar.status, \
                    ar.approver_id, au.username AS approver_username, ar.decision_note, \
                    ar.approved_at, ar.expires_at, ar.revoked_at, ar.created_at \
             FROM access_requests ar \
             JOIN users ru ON ru.id = ar.requester_id \
             JOIN assets a ON a.id = ar.asset_id \
             LEFT JOIN users au ON au.id = ar.approver_id \
             WHERE ($1 OR ar.requester_id = $2) \
               AND ($3::text IS NULL OR ar.status = $3) \
             ORDER BY ar.created_at DESC \
             LIMIT 200",
        )
        .bind(is_privileged)
        .bind(viewer.id)
        .bind(status_filter.filter(|s| !s.trim().is_empty()))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list JIT access requests: {e}")))?;

        Ok(rows.into_iter().map(joined_to_dto).collect())
    }

    /// Approve a pending JIT access request. Strictly forbids self-approval!
    pub async fn approve_request(
        &self,
        approver: &UserRow,
        request_id: Uuid,
        note: &str,
        client_ip: &str,
    ) -> Result<AccessRequestDto, AppError> {
        let existing = self.load_raw_request(request_id).await?;
        if existing.requester_id == approver.id {
            let _ = self
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: Some(approver.id),
                    event_type: "jit.approve_self_blocked",
                    target_type: "access_request",
                    target_id: Some(&request_id.to_string()),
                    client_ip: Some(client_ip),
                    decision: "deny",
                    detail: serde_json::json!({ "reason": "self-approval forbidden" }),
                })
                .await;
            return Err(AppError::Forbidden(
                "self-approval is strictly forbidden for JIT access requests".into(),
            ));
        }

        let updated = sqlx::query_as::<_, AccessRequestRow>(
            "UPDATE access_requests \
             SET status = 'approved', \
                 approver_id = $2, \
                 decision_note = $3, \
                 approved_at = NOW(), \
                 expires_at = NOW() + make_interval(mins => duration_mins) \
             WHERE id = $1 AND status = 'pending' \
             RETURNING *",
        )
        .bind(request_id)
        .bind(approver.id)
        .bind(note.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to approve JIT request: {e}")))?;

        if updated.is_none() {
            return Err(AppError::Conflict(
                "JIT request is no longer in pending state".into(),
            ));
        }

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(approver.id),
                event_type: "jit.approve",
                target_type: "access_request",
                target_id: Some(&request_id.to_string()),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "requester_id": existing.requester_id,
                    "asset_id": existing.asset_id,
                    "os_username": existing.os_username,
                    "duration_mins": existing.duration_mins,
                    "note": note.trim(),
                }),
            })
            .await;

        let dto = self.get_request_dto(request_id).await?;
        self.webhooks
            .spawn_notify(dto_to_webhook_event("jit.approved", &dto));
        Ok(dto)
    }

    /// Deny a pending JIT access request.
    pub async fn deny_request(
        &self,
        approver: &UserRow,
        request_id: Uuid,
        note: &str,
        client_ip: &str,
    ) -> Result<AccessRequestDto, AppError> {
        let updated = sqlx::query_as::<_, AccessRequestRow>(
            "UPDATE access_requests \
             SET status = 'denied', approver_id = $2, decision_note = $3 \
             WHERE id = $1 AND status = 'pending' \
             RETURNING *",
        )
        .bind(request_id)
        .bind(approver.id)
        .bind(note.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to deny JIT request: {e}")))?;

        if updated.is_none() {
            return Err(AppError::Conflict(
                "JIT request is not found or no longer pending".into(),
            ));
        }

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(approver.id),
                event_type: "jit.deny",
                target_type: "access_request",
                target_id: Some(&request_id.to_string()),
                client_ip: Some(client_ip),
                decision: "deny",
                detail: serde_json::json!({ "note": note.trim() }),
            })
            .await;

        let dto = self.get_request_dto(request_id).await?;
        self.webhooks
            .spawn_notify(dto_to_webhook_event("jit.denied", &dto));
        Ok(dto)
    }

    /// Immediately revoke an approved JIT access ticket and kill matching active sessions.
    pub async fn revoke_request(
        &self,
        revoker: &UserRow,
        request_id: Uuid,
        note: &str,
        client_ip: &str,
    ) -> Result<AccessRequestDto, AppError> {
        let updated = sqlx::query_as::<_, AccessRequestRow>(
            "UPDATE access_requests \
             SET status = 'revoked', \
                 revoked_at = NOW(), \
                 decision_note = CASE WHEN $2 <> '' THEN $2 ELSE decision_note END \
             WHERE id = $1 AND status = 'approved' \
             RETURNING *",
        )
        .bind(request_id)
        .bind(note.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to revoke JIT request: {e}")))?
        .ok_or_else(|| {
            AppError::Conflict("JIT request is not found or not currently approved".into())
        })?;

        let killed = self
            .kill_matching_active_sessions(
                updated.requester_id,
                updated.asset_id,
                &updated.os_username,
                "JIT access ticket revoked by administrator",
            )
            .await;

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(revoker.id),
                event_type: "jit.revoke",
                target_type: "access_request",
                target_id: Some(&request_id.to_string()),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "killed_active_sessions": killed,
                    "note": note.trim(),
                }),
            })
            .await;

        let dto = self.get_request_dto(request_id).await?;
        self.webhooks
            .spawn_notify(dto_to_webhook_event("jit.revoked", &dto));
        Ok(dto)
    }

    /// Check whether `user_id` currently holds a live, approved JIT ticket for `(asset_id, os_username, action)`.
    pub async fn has_active_approved_ticket(
        &self,
        user_id: Uuid,
        asset_id: Uuid,
        os_username: &str,
        action: &str,
    ) -> Result<bool, AppError> {
        self.repo
            .has_active_jit_ticket(user_id, asset_id, os_username, action)
            .await
    }

    /// Mark expired approved JIT tickets as `expired` and return how many transitioned.
    pub async fn expire_overdue_requests(&self) -> Result<u64, AppError> {
        let expired_rows = sqlx::query_as::<_, AccessRequestRow>(
            "UPDATE access_requests \
             SET status = 'expired' \
             WHERE status = 'approved' AND expires_at <= NOW() \
             RETURNING *",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to expire overdue JIT requests: {e}")))?;

        let count = u64::try_from(expired_rows.len()).unwrap_or(0);
        for row in expired_rows {
            let killed = self
                .kill_matching_active_sessions(
                    row.requester_id,
                    row.asset_id,
                    &row.os_username,
                    "JIT temporary access ticket expired",
                )
                .await;
            if killed > 0 {
                info!(
                    request_id = %row.id,
                    killed_sessions = killed,
                    "terminated active sessions after JIT ticket expiration"
                );
            }
        }
        Ok(count)
    }

    async fn kill_matching_active_sessions(
        &self,
        user_id: Uuid,
        asset_id: Uuid,
        os_username: &str,
        reason: &str,
    ) -> usize {
        let active_ids: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM sessions \
             WHERE user_id = $1 AND asset_id = $2 AND os_username = $3 AND status = 'active'",
        )
        .bind(user_id)
        .bind(asset_id)
        .bind(os_username)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        for (session_id,) in &active_ids {
            let _ = self
                .event_bus
                .publish(&ControlEvent::KillSession {
                    session_id: *session_id,
                    reason: reason.to_owned(),
                })
                .await;
        }
        active_ids.len()
    }

    async fn load_raw_request(&self, id: Uuid) -> Result<AccessRequestRow, AppError> {
        sqlx::query_as::<_, AccessRequestRow>("SELECT * FROM access_requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to load JIT request: {e}")))?
            .ok_or_else(|| AppError::NotFound("JIT access request not found".into()))
    }

    async fn get_request_dto(&self, id: Uuid) -> Result<AccessRequestDto, AppError> {
        let row = sqlx::query_as::<_, JoinedAccessRequestRow>(
            "SELECT ar.id, ar.requester_id, ru.username AS requester_username, \
                    ar.asset_id, a.name AS asset_name, ar.asset_account_id, \
                    ar.os_username, ar.action, ar.reason, ar.duration_mins, ar.status, \
                    ar.approver_id, au.username AS approver_username, ar.decision_note, \
                    ar.approved_at, ar.expires_at, ar.revoked_at, ar.created_at \
             FROM access_requests ar \
             JOIN users ru ON ru.id = ar.requester_id \
             JOIN assets a ON a.id = ar.asset_id \
             LEFT JOIN users au ON au.id = ar.approver_id \
             WHERE ar.id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to fetch JIT request details: {e}")))?
        .ok_or_else(|| AppError::NotFound("JIT access request not found".into()))?;
        Ok(joined_to_dto(row))
    }
}

fn joined_to_dto(row: JoinedAccessRequestRow) -> AccessRequestDto {
    AccessRequestDto {
        id: row.id,
        requester_id: row.requester_id,
        requester_username: row.requester_username,
        asset_id: row.asset_id,
        asset_name: row.asset_name,
        asset_account_id: row.asset_account_id,
        os_username: row.os_username,
        action: row.action,
        reason: row.reason,
        duration_mins: row.duration_mins,
        status: match row.status.as_str() {
            "approved" => AccessRequestStatus::Approved,
            "denied" => AccessRequestStatus::Denied,
            "expired" => AccessRequestStatus::Expired,
            "revoked" => AccessRequestStatus::Revoked,
            _ => AccessRequestStatus::Pending,
        },
        approver_id: row.approver_id,
        approver_username: row.approver_username,
        decision_note: row.decision_note,
        approved_at: row.approved_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        created_at: row.created_at,
    }
}

fn dto_to_webhook_event(event: &str, dto: &AccessRequestDto) -> JitWebhookEvent {
    JitWebhookEvent {
        event: event.to_owned(),
        request_id: dto.id,
        requester: dto.requester_username.clone(),
        approver: dto.approver_username.clone(),
        asset_name: dto.asset_name.clone(),
        os_username: dto.os_username.clone(),
        action: dto.action.clone(),
        duration_mins: dto.duration_mins,
        reason: dto.reason.clone(),
        status: dto.status.as_str().to_owned(),
        decision_note: dto.decision_note.clone(),
        occurred_at: Utc::now(),
    }
}
