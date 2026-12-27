use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use picket_api_types::{
    AssetProtocol, AuditEventDto, CommandChannelType, CommandSearchQuery, PageResponse,
    PrincipalType, SessionClientSource, SessionCommandDto, SessionDto, SessionRiskSummaryDto,
    SessionStatus, TerminateSessionRequest,
};
use picket_audit::verify_and_decompress_cast;
use picket_core::{AppError, ControlEvent, ControlEventBus};
use picket_db::{AuditEventRow, NewAuditEvent, RecordingRow, SessionCommandRow};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AuditorUser, ClientIp, VerifiedUser};
use crate::state::AppState;

#[derive(Debug, sqlx::FromRow)]
struct SessionJoinedRow {
    id: Uuid,
    user_id: Uuid,
    username: String,
    principal_type: String,
    sponsor_user_id: Option<Uuid>,
    asset_id: Uuid,
    asset_name: String,
    os_username: String,
    protocol: String,
    client_source: String,
    client_ip: String,
    gateway_node_id: String,
    status: String,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    close_reason: Option<String>,
    has_recording: bool,
    ai_risk_summary: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct SessionListQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
}

/// `GET /api/v1/sessions`
pub async fn list_sessions(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    Query(query): Query<SessionListQuery>,
) -> ApiResult<Json<Vec<SessionDto>>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows = if principal.is_auditor_or_admin() {
        sqlx::query_as::<_, SessionJoinedRow>(
            "SELECT s.id, s.user_id, u.username, s.principal_type, s.sponsor_user_id, \
                    s.asset_id, a.name AS asset_name, s.os_username, s.protocol, \
                    s.client_source, s.client_ip, s.gateway_node_id, s.status, \
                    s.started_at, s.ended_at, s.close_reason, \
                    (r.session_id IS NOT NULL) AS has_recording, s.ai_risk_summary \
             FROM sessions s \
             INNER JOIN users u ON u.id = s.user_id \
             INNER JOIN assets a ON a.id = s.asset_id \
             LEFT JOIN recordings r ON r.session_id = s.id \
             WHERE ($1::text IS NULL OR s.status = $1) \
             ORDER BY s.started_at DESC \
             LIMIT $2",
        )
        .bind(query.status.as_deref())
        .bind(limit)
        .fetch_all(&state.pool)
        .await
    } else {
        sqlx::query_as::<_, SessionJoinedRow>(
            "SELECT s.id, s.user_id, u.username, s.principal_type, s.sponsor_user_id, \
                    s.asset_id, a.name AS asset_name, s.os_username, s.protocol, \
                    s.client_source, s.client_ip, s.gateway_node_id, s.status, \
                    s.started_at, s.ended_at, s.close_reason, \
                    (r.session_id IS NOT NULL) AS has_recording, s.ai_risk_summary \
             FROM sessions s \
             INNER JOIN users u ON u.id = s.user_id \
             INNER JOIN assets a ON a.id = s.asset_id \
             LEFT JOIN recordings r ON r.session_id = s.id \
             WHERE s.user_id = $1 AND ($2::text IS NULL OR s.status = $2) \
             ORDER BY s.started_at DESC \
             LIMIT $3",
        )
        .bind(principal.id)
        .bind(query.status.as_deref())
        .bind(limit)
        .fetch_all(&state.pool)
        .await
    }
    .map_err(|e| ApiError(AppError::Storage(format!("failed to list sessions: {e}"))))?;

    Ok(Json(rows.into_iter().map(joined_to_dto).collect()))
}

/// `GET /api/v1/sessions/:id`
pub async fn get_session(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Json<SessionDto>> {
    let row = sqlx::query_as::<_, SessionJoinedRow>(
        "SELECT s.id, s.user_id, u.username, s.principal_type, s.sponsor_user_id, \
                s.asset_id, a.name AS asset_name, s.os_username, s.protocol, \
                s.client_source, s.client_ip, s.gateway_node_id, s.status, \
                s.started_at, s.ended_at, s.close_reason, \
                (r.session_id IS NOT NULL) AS has_recording, s.ai_risk_summary \
         FROM sessions s \
         INNER JOIN users u ON u.id = s.user_id \
         INNER JOIN assets a ON a.id = s.asset_id \
         LEFT JOIN recordings r ON r.session_id = s.id \
         WHERE s.id = $1",
    )
    .bind(session_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("failed to fetch session: {e}"))))?
    .ok_or_else(|| ApiError(AppError::NotFound("session not found".into())))?;

    if !principal.is_auditor_or_admin() && row.user_id != principal.id {
        return Err(ApiError(AppError::Forbidden(
            "insufficient permissions to view this session".into(),
        )));
    }
    Ok(Json(joined_to_dto(row)))
}

/// `POST /api/v1/sessions/:id/terminate` — broadcasts `KillSession` over PostgreSQL `NOTIFY` & local registry.
pub async fn terminate_session(
    State(state): State<AppState>,
    AuditorUser(actor): AuditorUser,
    ClientIp(client_ip): ClientIp,
    Path(session_id): Path<Uuid>,
    body: Option<Json<TerminateSessionRequest>>,
) -> ApiResult<Json<serde_json::Value>> {
    let reason = body.map_or_else(
        || "Terminated by administrator".to_string(),
        |Json(req)| req.reason,
    );

    let killed_locally = state.registry.kill_local(session_id, reason.clone());
    state
        .event_bus
        .publish(&ControlEvent::KillSession {
            session_id,
            reason: reason.clone(),
        })
        .await?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(actor.id),
            event_type: "session.terminate",
            target_type: "session",
            target_id: Some(&session_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "reason": reason, "killed_locally": killed_locally }),
        })
        .await;

    Ok(Json(serde_json::json!({
        "session_id": session_id,
        "terminated": true,
        "killed_locally": killed_locally
    })))
}

/// `GET /api/v1/audit/commands` — full-text command search over partitioned `session_commands`.
pub async fn search_commands(
    State(state): State<AppState>,
    AuditorUser(_auditor): AuditorUser,
    Query(query): Query<CommandSearchQuery>,
) -> ApiResult<Json<PageResponse<SessionCommandDto>>> {
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(50).clamp(1, 200);
    let offset = i64::from(page - 1) * i64::from(page_size);
    let q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let (rows, total) = match (query.session_id, q) {
        (Some(sid), Some(search)) => {
            let pattern = format!("%{search}%");
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM session_commands \
                 WHERE session_id = $1 AND (command_tsv @@ plainto_tsquery('simple', $2) OR command_text ILIKE $3)",
            )
            .bind(sid)
            .bind(search)
            .bind(&pattern)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("command count failed: {e}"))))?;

            let rows = sqlx::query_as::<_, SessionCommandRow>(
                "SELECT id, session_id, executed_at, offset_ms, channel_type, command_text, risk_action \
                 FROM session_commands \
                 WHERE session_id = $1 AND (command_tsv @@ plainto_tsquery('simple', $2) OR command_text ILIKE $3) \
                 ORDER BY executed_at ASC \
                 LIMIT $4 OFFSET $5",
            )
            .bind(sid)
            .bind(search)
            .bind(&pattern)
            .bind(i64::from(page_size))
            .bind(offset)
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("command search failed: {e}"))))?;
            (rows, total)
        }
        (Some(sid), None) => {
            let total: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM session_commands WHERE session_id = $1")
                    .bind(sid)
                    .fetch_one(&state.pool)
                    .await
                    .map_err(|e| {
                        ApiError(AppError::Storage(format!("command count failed: {e}")))
                    })?;

            let rows = sqlx::query_as::<_, SessionCommandRow>(
                "SELECT id, session_id, executed_at, offset_ms, channel_type, command_text, risk_action \
                 FROM session_commands \
                 WHERE session_id = $1 \
                 ORDER BY offset_ms ASC, executed_at ASC \
                 LIMIT $2 OFFSET $3",
            )
            .bind(sid)
            .bind(i64::from(page_size))
            .bind(offset)
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("command list failed: {e}"))))?;
            (rows, total)
        }
        (None, Some(search)) => {
            let pattern = format!("%{search}%");
            let total: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM session_commands \
                 WHERE command_tsv @@ plainto_tsquery('simple', $1) OR command_text ILIKE $2",
            )
            .bind(search)
            .bind(&pattern)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("command count failed: {e}"))))?;

            let rows = sqlx::query_as::<_, SessionCommandRow>(
                "SELECT id, session_id, executed_at, offset_ms, channel_type, command_text, risk_action \
                 FROM session_commands \
                 WHERE command_tsv @@ plainto_tsquery('simple', $1) OR command_text ILIKE $2 \
                 ORDER BY executed_at DESC \
                 LIMIT $3 OFFSET $4",
            )
            .bind(search)
            .bind(&pattern)
            .bind(i64::from(page_size))
            .bind(offset)
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("command search failed: {e}"))))?;
            (rows, total)
        }
        (None, None) => {
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM session_commands")
                .fetch_one(&state.pool)
                .await
                .map_err(|e| ApiError(AppError::Storage(format!("command count failed: {e}"))))?;

            let rows = sqlx::query_as::<_, SessionCommandRow>(
                "SELECT id, session_id, executed_at, offset_ms, channel_type, command_text, risk_action \
                 FROM session_commands \
                 ORDER BY executed_at DESC \
                 LIMIT $1 OFFSET $2",
            )
            .bind(i64::from(page_size))
            .bind(offset)
            .fetch_all(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("command list failed: {e}"))))?;
            (rows, total)
        }
    };

    let items = rows
        .into_iter()
        .map(|r| SessionCommandDto {
            id: r.id,
            session_id: r.session_id,
            executed_at: r.executed_at,
            offset_ms: r.offset_ms,
            channel_type: match r.channel_type.as_str() {
                "exec" => CommandChannelType::Exec,
                "sftp" => CommandChannelType::Sftp,
                "sql" => CommandChannelType::Sql,
                "k8s_api" => CommandChannelType::K8sApi,
                "mcp_readonly" => CommandChannelType::McpReadonly,
                "mcp_write" => CommandChannelType::McpWrite,
                _ => CommandChannelType::Pty,
            },
            command_text: r.command_text,
            risk_action: r.risk_action,
        })
        .collect();

    Ok(Json(PageResponse {
        items,
        total,
        page,
        page_size,
    }))
}

#[derive(Debug, Deserialize)]
pub struct AuditEventsQuery {
    pub limit: Option<i64>,
}

/// `GET /api/v1/audit/events`
pub async fn list_audit_events(
    State(state): State<AppState>,
    AuditorUser(_auditor): AuditorUser,
    Query(query): Query<AuditEventsQuery>,
) -> ApiResult<Json<Vec<AuditEventDto>>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows = sqlx::query_as::<_, AuditEventRow>(
        "SELECT id, occurred_at, actor_id, event_type, target_type, target_id, client_ip, decision, detail \
         FROM audit_events ORDER BY occurred_at DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("failed to list audit events: {e}"))))?;

    let items = rows
        .into_iter()
        .map(|r| AuditEventDto {
            id: r.id,
            occurred_at: r.occurred_at,
            actor_id: r.actor_id,
            event_type: r.event_type,
            target_type: r.target_type,
            target_id: r.target_id,
            client_ip: r.client_ip,
            decision: r.decision,
            detail: r.detail,
        })
        .collect();
    Ok(Json(items))
}

/// `GET /api/v1/audit/recordings/:session_id/stream` — verifies SHA-256 and streams asciinema v2 `.cast`.
pub async fn stream_recording(
    State(state): State<AppState>,
    AuditorUser(_auditor): AuditorUser,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Response> {
    let rec = sqlx::query_as::<_, RecordingRow>("SELECT * FROM recordings WHERE session_id = $1")
        .bind(session_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to query recording: {e}"))))?
        .ok_or_else(|| ApiError(AppError::NotFound("recording not found for session".into())))?;

    let compressed = state.recording_store.get_bytes(&rec.object_key).await?;
    let cast_ndjson = verify_and_decompress_cast(&compressed, &rec.sha256_checksum)?;

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-asciicast; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600"),
    );
    Ok((headers, Body::from(cast_ndjson)).into_response())
}

/// `GET /api/v1/audit/recordings/:session_id/rdp-frames` — verifies SHA-256 and returns
/// timestamped PNG tile frames (`Vec<RdpRecordedFrame>`) for HTML5 Canvas graphical replay.
pub async fn get_rdp_recording_frames(
    State(state): State<AppState>,
    AuditorUser(_auditor): AuditorUser,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Json<Vec<picket_gateway_rdp::recorder::RdpRecordedFrame>>> {
    let rec = sqlx::query_as::<_, RecordingRow>("SELECT * FROM recordings WHERE session_id = $1")
        .bind(session_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to query recording: {e}"))))?
        .ok_or_else(|| ApiError(AppError::NotFound("recording not found for session".into())))?;

    if rec.format != picket_gateway_rdp::recorder::RDP_RECORDING_FORMAT {
        return Err(ApiError(AppError::BadRequest(format!(
            "recording for session {session_id} is format '{}', not graphical RDP frames",
            rec.format
        ))));
    }

    let compressed = state.recording_store.get_bytes(&rec.object_key).await?;
    let frames =
        picket_gateway_rdp::recorder::decode_rdp_recording_zst(&compressed, &rec.sha256_checksum)?;
    Ok(Json(frames))
}

/// `POST /api/v1/audit/sessions/:id/analyze` — offline post-session AI/deterministic risk summary with secret scrubbing.
pub async fn analyze_session(
    State(state): State<AppState>,
    AuditorUser(actor): AuditorUser,
    ClientIp(client_ip): ClientIp,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Json<SessionRiskSummaryDto>> {
    let summary = picket_ai::analyze_session_risk(&state.pool, session_id).await?;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(actor.id),
            event_type: "audit.session.analyze",
            target_type: "session",
            target_id: Some(&session_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "risk_score": summary.risk_score,
                "risk_level": summary.risk_level,
                "analyzer": summary.analyzer,
            }),
        })
        .await;
    Ok(Json(summary))
}

fn joined_to_dto(row: SessionJoinedRow) -> SessionDto {
    SessionDto {
        id: row.id,
        user_id: row.user_id,
        username: row.username,
        principal_type: match row.principal_type.as_str() {
            "service" => PrincipalType::Service,
            "ai_agent" => PrincipalType::AiAgent,
            _ => PrincipalType::Human,
        },
        sponsor_user_id: row.sponsor_user_id,
        asset_id: row.asset_id,
        asset_name: row.asset_name,
        os_username: row.os_username,
        protocol: match row.protocol.as_str() {
            "postgres" => AssetProtocol::Postgres,
            "mysql" => AssetProtocol::Mysql,
            "redis" => AssetProtocol::Redis,
            "k8s" => AssetProtocol::K8s,
            "rdp" => AssetProtocol::Rdp,
            "vnc" => AssetProtocol::Vnc,
            _ => AssetProtocol::Ssh,
        },
        client_source: match row.client_source.as_str() {
            "native_ssh" => SessionClientSource::NativeSsh,
            "mcp_agent" => SessionClientSource::McpAgent,
            "native_pg" => SessionClientSource::NativePg,
            "native_mysql" => SessionClientSource::NativeMysql,
            "native_redis" => SessionClientSource::NativeRedis,
            "k8s_proxy" => SessionClientSource::K8sProxy,
            "web_vnc" => SessionClientSource::WebVnc,
            _ => SessionClientSource::Web,
        },
        client_ip: row.client_ip,
        gateway_node_id: row.gateway_node_id,
        status: match row.status.as_str() {
            "active" => SessionStatus::Active,
            "terminated" => SessionStatus::Terminated,
            _ => SessionStatus::Closed,
        },
        started_at: row.started_at,
        ended_at: row.ended_at,
        close_reason: row.close_reason,
        has_recording: row.has_recording,
        ai_risk_summary: row.ai_risk_summary,
    }
}
