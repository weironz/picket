use axum::Json;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::{Duration, Utc};
use picket_api_types::{
    AgentDto, AgentMode, AgentStatus, CreateAgentTokenRequest, CreateAgentTokenResponse,
    EnrollAgentRequest, EnrollAgentResponse,
};
use picket_ca::DEFAULT_AGENT_CERT_TTL_DAYS;
use picket_core::{AppError, new_id_v7};
use picket_db::{AgentEnrollmentTokenRow, AgentRow, NewAuditEvent};
use picket_tunnel::{CidrGuard, serve_agent_websocket};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser};
use crate::state::AppState;

/// `GET /api/v1/agents` — list all enrolled reverse-tunnel agents with real-time connectivity status.
pub async fn list_agents(
    State(state): State<AppState>,
    VerifiedUser(_user): VerifiedUser,
) -> ApiResult<Json<Vec<AgentDto>>> {
    let rows = sqlx::query_as::<_, AgentRow>("SELECT * FROM agents ORDER BY created_at DESC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to list agents: {e}"))))?;

    let dtos = rows
        .into_iter()
        .map(|row| {
            let live_online = state.tunnel_registry.is_online(row.id);
            agent_row_to_dto(&row, live_online)
        })
        .collect();
    Ok(Json(dtos))
}

/// `POST /api/v1/agents/tokens` — issue a single-use enrollment token for a new `picket-agent`.
pub async fn create_enrollment_token(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateAgentTokenRequest>,
) -> ApiResult<Json<CreateAgentTokenResponse>> {
    let cidrs = normalize_cidrs(req.mode, &req.allowed_cidrs)?;
    // Validate CIDRs eagerly before persisting token.
    let _ = CidrGuard::from_cidrs(&cidrs).map_err(ApiError)?;

    let ttl_mins = req.ttl_mins.clamp(5, 24 * 60);
    let expires_at = Utc::now() + Duration::minutes(i64::from(ttl_mins));

    let raw_token = generate_secret_token("pkt_enroll_");
    let token_hash = sha256_bytes(raw_token.as_bytes());
    let id = new_id_v7();
    let cidrs_json = serde_json::to_value(&cidrs).unwrap_or_else(|_| serde_json::json!([]));
    let name_hint = req.name_hint.trim();

    sqlx::query(
        "INSERT INTO agent_enrollment_tokens \
         (id, token_hash, name_hint, mode, allowed_cidrs, expires_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(&token_hash)
    .bind(name_hint)
    .bind(req.mode.as_str())
    .bind(&cidrs_json)
    .bind(expires_at)
    .bind(admin.id)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to create enrollment token: {e}"
        )))
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "agent.token_create",
            target_type: "agent_enrollment_token",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "name_hint": name_hint,
                "mode": req.mode.as_str(),
                "allowed_cidrs": cidrs,
                "ttl_mins": ttl_mins,
            }),
        })
        .await;

    let name_flag = if name_hint.is_empty() {
        String::new()
    } else {
        format!(" --name '{name_hint}'")
    };
    let enroll_command = format!(
        "picket-agent enroll --server '{}' --token '{}'{} && picket-agent run",
        state.public_url.trim_end_matches('/'),
        raw_token,
        name_flag
    );

    Ok(Json(CreateAgentTokenResponse {
        id,
        enrollment_token: raw_token,
        mode: req.mode,
        allowed_cidrs: cidrs,
        expires_at,
        enroll_command,
    }))
}

/// `POST /api/v1/agents/enroll` — exchange a one-time enrollment token for an agent identity + X.509 mTLS cert.
pub async fn enroll_agent(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<EnrollAgentRequest>,
) -> ApiResult<Json<EnrollAgentResponse>> {
    let raw_token = req.enrollment_token.trim();
    if raw_token.is_empty() {
        return Err(ApiError(AppError::Unauthorized(
            "enrollment_token is required".into(),
        )));
    }
    let token_hash = sha256_bytes(raw_token.as_bytes());

    let token_row = sqlx::query_as::<_, AgentEnrollmentTokenRow>(
        "UPDATE agent_enrollment_tokens \
         SET used_at = NOW() \
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW() \
         RETURNING *",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to redeem enrollment token: {e}"
        )))
    })?
    .ok_or_else(|| {
        ApiError(AppError::Unauthorized(
            "enrollment token is invalid, expired, or already used".into(),
        ))
    })?;

    let agent_name = if !req.name.trim().is_empty() {
        req.name.trim().to_owned()
    } else if !token_row.name_hint.trim().is_empty() {
        token_row.name_hint.trim().to_owned()
    } else {
        format!("agent-{}", &new_id_v7().to_string()[..8])
    };

    let agent_id = new_id_v7();
    let issued_cert = state
        .x509_ca
        .issue_agent_cert(agent_id, &agent_name, DEFAULT_AGENT_CERT_TTL_DAYS)
        .await
        .map_err(ApiError)?;

    let auth_token = generate_secret_token("pkt_agt_");
    let auth_token_hash = sha256_bytes(auth_token.as_bytes());
    let version = req.version.trim();

    let agent_row = sqlx::query_as::<_, AgentRow>(
        "INSERT INTO agents \
         (id, name, mode, allowed_cidrs, status, version, cert_fingerprint, auth_token_hash) \
         VALUES ($1, $2, $3, $4, 'offline', $5, $6, $7) \
         RETURNING *",
    )
    .bind(agent_id)
    .bind(&agent_name)
    .bind(&token_row.mode)
    .bind(&token_row.allowed_cidrs)
    .bind(version)
    .bind(&issued_cert.fingerprint_sha256)
    .bind(&auth_token_hash)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "agent name '{agent_name}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!("failed to register agent: {e}")))
        }
    })?;

    let _ = sqlx::query("UPDATE agent_enrollment_tokens SET used_by_agent_id = $2 WHERE id = $1")
        .bind(token_row.id)
        .bind(agent_id)
        .execute(&state.pool)
        .await;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: token_row.created_by,
            event_type: "agent.enroll",
            target_type: "agent",
            target_id: Some(&agent_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "agent_name": agent_name,
                "mode": token_row.mode,
                "cert_fingerprint": issued_cert.fingerprint_sha256,
                "spiffe_uri": issued_cert.spiffe_uri,
            }),
        })
        .await;

    Ok(Json(EnrollAgentResponse {
        agent: agent_row_to_dto(&agent_row, false),
        auth_token,
        cert_pem: issued_cert.cert_pem,
        key_pem: issued_cert.key_pem,
        ca_cert_pem: issued_cert.ca_cert_pem,
        cert_expires_at: issued_cert.expires_at,
    }))
}

/// `DELETE /api/v1/agents/{id}` — revoke an agent and immediately terminate its active reverse tunnel.
pub async fn revoke_agent(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let res = sqlx::query("UPDATE agents SET status = 'revoked', updated_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to revoke agent: {e}"))))?;

    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound("agent not found".into())));
    }

    let disconnected = state.tunnel_registry.disconnect(id);
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "agent.revoke",
            target_type: "agent",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "disconnected_active_tunnel": disconnected }),
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/agent/tunnel` — outbound WebSocket reverse tunnel endpoint for enrolled `picket-agent` instances.
pub async fn agent_tunnel_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError(AppError::Unauthorized("missing agent Bearer token".into())))?;

    let agent_id_str = headers
        .get("x-picket-agent-id")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(AppError::Unauthorized(
                "missing X-Picket-Agent-Id header".into(),
            ))
        })?;
    let agent_id = Uuid::parse_str(agent_id_str.trim())
        .map_err(|_| ApiError(AppError::Unauthorized("invalid X-Picket-Agent-Id".into())))?;

    let cert_fp = headers
        .get("x-picket-agent-cert-fingerprint")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let version = headers
        .get("x-picket-agent-version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
        .to_owned();

    let token_hash = sha256_bytes(auth_header.trim().as_bytes());
    let agent = sqlx::query_as::<_, AgentRow>(
        "SELECT * FROM agents WHERE id = $1 AND auth_token_hash = $2",
    )
    .bind(agent_id)
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to authenticate agent: {e}"
        )))
    })?
    .ok_or_else(|| ApiError(AppError::Unauthorized("invalid agent credentials".into())))?;

    if agent.status == "revoked" {
        return Err(ApiError(AppError::Forbidden(
            "agent has been revoked".into(),
        )));
    }
    if cert_fp.is_empty() || agent.cert_fingerprint != cert_fp {
        return Err(ApiError(AppError::Unauthorized(
            "agent certificate fingerprint missing or mismatch".into(),
        )));
    }

    let pool = state.pool.clone();
    let registry = state.tunnel_registry.clone();

    Ok(ws.on_upgrade(move |socket| async move {
        let _ = sqlx::query(
            "UPDATE agents \
             SET status = 'online', version = CASE WHEN $2 <> '' THEN $2 ELSE version END, \
                 last_heartbeat_at = NOW(), updated_at = NOW() \
             WHERE id = $1 AND status <> 'revoked'",
        )
        .bind(agent_id)
        .bind(&version)
        .execute(&pool)
        .await;

        let hb_pool = pool.clone();
        serve_agent_websocket(agent_id, socket, registry, move || {
            let p = hb_pool.clone();
            tokio::spawn(async move {
                let _ = sqlx::query(
                    "UPDATE agents SET last_heartbeat_at = NOW(), updated_at = NOW() WHERE id = $1",
                )
                .bind(agent_id)
                .execute(&p)
                .await;
            });
        })
        .await;

        let _ = sqlx::query(
            "UPDATE agents SET status = 'offline', updated_at = NOW() \
             WHERE id = $1 AND status = 'online'",
        )
        .bind(agent_id)
        .execute(&pool)
        .await;
    }))
}

fn normalize_cidrs(mode: AgentMode, requested: &[String]) -> Result<Vec<String>, ApiError> {
    let cleaned: Vec<String> = requested
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return match mode {
            AgentMode::Host => Ok(vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]),
            AgentMode::Subnet => Err(ApiError(AppError::BadRequest(
                "subnet mode requires at least one allowed CIDR (e.g. 10.1.30.0/24)".into(),
            ))),
        };
    }
    Ok(cleaned)
}

fn generate_secret_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    format!("{prefix}{}", hex::encode(bytes))
}

fn sha256_bytes(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

fn agent_row_to_dto(row: &AgentRow, live_online: bool) -> AgentDto {
    let allowed_cidrs: Vec<String> =
        serde_json::from_value(row.allowed_cidrs.clone()).unwrap_or_default();
    let status = if row.status == "revoked" {
        AgentStatus::Revoked
    } else if live_online {
        AgentStatus::Online
    } else {
        AgentStatus::Offline
    };
    AgentDto {
        id: row.id,
        name: row.name.clone(),
        mode: match row.mode.as_str() {
            "subnet" => AgentMode::Subnet,
            _ => AgentMode::Host,
        },
        allowed_cidrs,
        status,
        version: row.version.clone(),
        cert_fingerprint: row.cert_fingerprint.clone(),
        last_heartbeat_at: row.last_heartbeat_at,
        created_at: row.created_at,
    }
}
