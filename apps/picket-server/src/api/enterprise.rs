//! Phase 5 Step 33 Enterprise Operations APIs:
//! - Scheduled Remote Credential Rotation (`rotation_schedules`)
//! - Live High-Risk Command Suspend-and-Approve (`command_approvals` + PG `LISTEN/NOTIFY` broadcast)

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use picket_api_types::{
    CommandApprovalDto, CreateRotationScheduleRequest, DecideAccessRequestPayload,
    RotationScheduleDto,
};
use picket_core::{AppError, ControlEvent, ControlEventBus, new_id_v7};
use picket_db::NewAuditEvent;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser};
use crate::state::AppState;

// ============================================================================
// 1. Scheduled Remote Credential Rotation
// ============================================================================

#[derive(Debug, sqlx::FromRow)]
struct RotationScheduleRow {
    id: Uuid,
    asset_id: Uuid,
    asset_account_id: Uuid,
    interval_hours: i32,
    apply_to_target: bool,
    is_enabled: bool,
    last_run_at: Option<DateTime<Utc>>,
    next_run_at: DateTime<Utc>,
    last_status: String,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
}

fn schedule_row_to_dto(r: RotationScheduleRow) -> RotationScheduleDto {
    RotationScheduleDto {
        id: r.id,
        asset_id: r.asset_id,
        asset_account_id: r.asset_account_id,
        interval_hours: r.interval_hours,
        apply_to_target: r.apply_to_target,
        is_enabled: r.is_enabled,
        last_run_at: r.last_run_at,
        next_run_at: r.next_run_at,
        last_status: r.last_status,
        last_error: r.last_error,
        created_at: r.created_at,
    }
}

/// `GET /api/v1/rotation-schedules`
pub async fn list_rotation_schedules(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<RotationScheduleDto>>> {
    let rows = sqlx::query_as::<_, RotationScheduleRow>(
        "SELECT id, asset_id, asset_account_id, interval_hours, apply_to_target, is_enabled, \
                last_run_at, next_run_at, last_status, last_error, created_at \
         FROM rotation_schedules ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "list rotation_schedules failed: {e}"
        )))
    })?;

    Ok(Json(rows.into_iter().map(schedule_row_to_dto).collect()))
}

/// `POST /api/v1/rotation-schedules`
pub async fn upsert_rotation_schedule(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateRotationScheduleRequest>,
) -> ApiResult<Json<RotationScheduleDto>> {
    let interval = req.interval_hours.clamp(1, 8760);
    let account = state
        .repo
        .find_asset_account_by_id(req.asset_account_id)
        .await?
        .filter(|a| a.asset_id == req.asset_id)
        .ok_or_else(|| ApiError(AppError::NotFound("asset account not found".into())))?;

    if account.secret_type == "none_ca" {
        return Err(ApiError(AppError::BadRequest(
            "SSH CA ephemeral-cert accounts do not need password rotation schedules".into(),
        )));
    }

    let id = new_id_v7();
    let next_run = Utc::now() + Duration::hours(i64::from(interval));
    let row = sqlx::query_as::<_, RotationScheduleRow>(
        "INSERT INTO rotation_schedules \
         (id, asset_id, asset_account_id, interval_hours, apply_to_target, is_enabled, next_run_at) \
         VALUES ($1, $2, $3, $4, $5, TRUE, $6) \
         ON CONFLICT (asset_account_id) DO UPDATE \
         SET interval_hours = EXCLUDED.interval_hours, \
             apply_to_target = EXCLUDED.apply_to_target, \
             is_enabled = TRUE, \
             next_run_at = EXCLUDED.next_run_at \
         RETURNING id, asset_id, asset_account_id, interval_hours, apply_to_target, is_enabled, \
                   last_run_at, next_run_at, last_status, last_error, created_at",
    )
    .bind(id)
    .bind(req.asset_id)
    .bind(req.asset_account_id)
    .bind(interval)
    .bind(req.apply_to_target)
    .bind(next_run)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("upsert rotation schedule failed: {e}"))))?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "rotation_schedule.upsert",
            target_type: "asset_account",
            target_id: Some(&req.asset_account_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "interval_hours": interval,
                "apply_to_target": req.apply_to_target,
            }),
        })
        .await;

    Ok(Json(schedule_row_to_dto(row)))
}

/// `DELETE /api/v1/rotation-schedules/{id}`
pub async fn delete_rotation_schedule(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let res = sqlx::query("DELETE FROM rotation_schedules WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "delete rotation schedule failed: {e}"
            )))
        })?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound(
            "rotation schedule not found".into(),
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// 2. High-Risk Command Suspend-and-Approve (`command_approvals`)
// ============================================================================

#[derive(Debug, sqlx::FromRow)]
struct CommandApprovalRow {
    id: Uuid,
    session_id: Uuid,
    user_id: Uuid,
    asset_id: Uuid,
    rule_name: String,
    command_text: String,
    status: String,
    decided_by: Option<Uuid>,
    decision_note: String,
    created_at: DateTime<Utc>,
    decided_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
}

fn approval_row_to_dto(r: CommandApprovalRow) -> CommandApprovalDto {
    CommandApprovalDto {
        id: r.id,
        session_id: r.session_id,
        user_id: r.user_id,
        asset_id: r.asset_id,
        rule_name: r.rule_name,
        command_text: r.command_text,
        status: r.status,
        decided_by: r.decided_by,
        decision_note: r.decision_note,
        created_at: r.created_at,
        decided_at: r.decided_at,
        expires_at: r.expires_at,
    }
}

#[derive(Debug, Deserialize)]
pub struct ListApprovalsQuery {
    pub status: Option<String>,
}

/// `GET /api/v1/command-approvals`
pub async fn list_command_approvals(
    State(state): State<AppState>,
    VerifiedUser(user): VerifiedUser,
    Query(q): Query<ListApprovalsQuery>,
) -> ApiResult<Json<Vec<CommandApprovalDto>>> {
    let is_admin = user.role.as_str() == "admin" || user.role.as_str() == "auditor";
    let status_filter = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let rows = if is_admin {
        match status_filter {
            Some(st) => sqlx::query_as::<_, CommandApprovalRow>(
                "SELECT * FROM command_approvals WHERE status = $1 ORDER BY created_at DESC LIMIT 100",
            )
            .bind(st)
            .fetch_all(&state.pool)
            .await,
            None => sqlx::query_as::<_, CommandApprovalRow>(
                "SELECT * FROM command_approvals ORDER BY created_at DESC LIMIT 100",
            )
            .fetch_all(&state.pool)
            .await,
        }
    } else {
        sqlx::query_as::<_, CommandApprovalRow>(
            "SELECT * FROM command_approvals WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100",
        )
        .bind(user.id)
        .fetch_all(&state.pool)
        .await
    }
    .map_err(|e| ApiError(AppError::Storage(format!("list command_approvals failed: {e}"))))?;

    Ok(Json(rows.into_iter().map(approval_row_to_dto).collect()))
}

/// `POST /api/v1/command-approvals/{id}/approve`
pub async fn approve_command(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    body: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<CommandApprovalDto>> {
    decide_command_approval(&state, &admin, &client_ip, id, true, body.map(|b| b.0.note)).await
}

/// `POST /api/v1/command-approvals/{id}/deny`
pub async fn deny_command(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    body: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<CommandApprovalDto>> {
    decide_command_approval(
        &state,
        &admin,
        &client_ip,
        id,
        false,
        body.map(|b| b.0.note),
    )
    .await
}

async fn decide_command_approval(
    state: &AppState,
    admin: &picket_iam::AuthenticatedPrincipal,
    client_ip: &str,
    id: Uuid,
    approved: bool,
    note_opt: Option<String>,
) -> ApiResult<Json<CommandApprovalDto>> {
    let status = if approved { "approved" } else { "denied" };
    let note = note_opt.unwrap_or_default();

    let row = sqlx::query_as::<_, CommandApprovalRow>(
        "UPDATE command_approvals \
         SET status = $1, decided_by = $2, decision_note = $3, decided_at = NOW() \
         WHERE id = $4 AND status = 'pending' \
         RETURNING *",
    )
    .bind(status)
    .bind(admin.id)
    .bind(&note)
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "update command_approval failed: {e}"
        )))
    })?
    .ok_or_else(|| {
        ApiError(AppError::NotFound(
            "pending command approval not found or already decided".into(),
        ))
    })?;

    // Broadcast cluster-wide via PostgreSQL LISTEN/NOTIFY so whichever picket-server node owns the
    // suspended SSH session wakes up immediately (<50ms, zero Redis).
    let _ = state
        .event_bus
        .publish(&ControlEvent::CommandApprovalDecided {
            approval_id: id,
            approved,
            decided_by: admin.username.clone(),
            note: note.clone(),
        })
        .await;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: if approved {
                "command_approval.approve"
            } else {
                "command_approval.deny"
            },
            target_type: "command_approval",
            target_id: Some(&id.to_string()),
            client_ip: Some(client_ip),
            decision: if approved { "allow" } else { "deny" },
            detail: serde_json::json!({
                "session_id": row.session_id,
                "rule_name": row.rule_name,
                "command_text": row.command_text,
                "note": note,
            }),
        })
        .await;

    Ok(Json(approval_row_to_dto(row)))
}
