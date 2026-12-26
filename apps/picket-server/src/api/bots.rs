//! Machine ID (`tbot`-style) workload identity management and short-lived certificate renewal API.
//!
//! Administrators provision non-human bots (`POST /api/v1/bots`) receiving a one-time Bearer token
//! (`pkt_bot_...`), and `picket-agent bot` continuously exchanges that token at `POST /api/v1/bots/renew`
//! for short-lived OpenSSH User Certificates and X.509 mTLS workload certificates.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Duration, Utc};
use picket_api_types::{
    CreateMachineBotRequest, CreateMachineBotResponse, MachineBotDto, RenewBotCredentialsRequest,
    RenewBotCredentialsResponse,
};
use picket_core::{AppError, new_id_v7};
use picket_db::NewAuditEvent;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp};
use crate::state::AppState;

#[derive(Debug, sqlx::FromRow)]
struct MachineBotRow {
    id: Uuid,
    name: String,
    principal_username: String,
    allowed_principals: serde_json::Value,
    ttl_secs: i32,
    is_enabled: bool,
    last_renewed_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

/// `GET /api/v1/bots` — list all configured Machine ID bots (admin only).
pub async fn list_bots(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<MachineBotDto>>> {
    let rows = sqlx::query_as::<_, MachineBotRow>(
        "SELECT id, name, principal_username, allowed_principals, ttl_secs, \
                is_enabled, last_renewed_at, expires_at, created_at \
         FROM machine_bots ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to list machine bots: {e}"
        )))
    })?;

    Ok(Json(rows.into_iter().map(row_to_dto).collect()))
}

/// `POST /api/v1/bots` — create a new Machine ID bot and return its one-time Bearer token.
pub async fn create_bot(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateMachineBotRequest>,
) -> ApiResult<Json<CreateMachineBotResponse>> {
    let name = req.name.trim().to_owned();
    if name.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "bot name must not be empty".into(),
        )));
    }
    let principal_username = req.principal_username.trim().to_owned();
    if principal_username.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "principal_username must not be empty".into(),
        )));
    }

    let ttl_secs = req.ttl_secs.clamp(60, 86_400);
    let mut allowed_principals: Vec<String> = req
        .allowed_principals
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed_principals.is_empty() {
        allowed_principals.push(principal_username.clone());
    }
    let allowed_json = serde_json::to_value(&allowed_principals)
        .unwrap_or_else(|_| serde_json::json!([principal_username]));

    let expires_in_days = req.expires_in_days.unwrap_or(90).clamp(1, 3650);
    let expires_at = Utc::now() + Duration::days(expires_in_days);

    let bot_token = generate_bot_token();
    let token_hash = sha256_bytes(bot_token.as_bytes());
    let id = new_id_v7();

    let row = sqlx::query_as::<_, MachineBotRow>(
        "INSERT INTO machine_bots \
         (id, name, principal_username, allowed_principals, token_hash, ttl_secs, is_enabled, expires_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, TRUE, $7, $8) \
         RETURNING id, name, principal_username, allowed_principals, ttl_secs, \
                   is_enabled, last_renewed_at, expires_at, created_at",
    )
    .bind(id)
    .bind(&name)
    .bind(&principal_username)
    .bind(&allowed_json)
    .bind(&token_hash)
    .bind(ttl_secs)
    .bind(expires_at)
    .bind(admin.id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "machine bot '{name}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!(
                "failed to create machine bot: {e}"
            )))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "bot.create",
            target_type: "machine_bot",
            target_id: Some(&row.id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "bot_name": row.name,
                "principal_username": row.principal_username,
                "allowed_principals": allowed_principals,
                "ttl_secs": row.ttl_secs,
                "expires_at": row.expires_at,
            }),
        })
        .await;

    Ok(Json(CreateMachineBotResponse {
        bot: row_to_dto(row),
        bot_token,
    }))
}

/// `DELETE /api/v1/bots/{id}` — revoke and remove a Machine ID bot immediately.
pub async fn delete_bot(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let deleted =
        sqlx::query_scalar::<_, String>("DELETE FROM machine_bots WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| {
                ApiError(AppError::Storage(format!(
                    "failed to revoke machine bot: {e}"
                )))
            })?;

    let Some(bot_name) = deleted else {
        return Err(ApiError(AppError::NotFound("machine bot not found".into())));
    };

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "bot.revoke",
            target_type: "machine_bot",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "bot_name": bot_name }),
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/bots/renew` — authenticate via `Authorization: Bearer pkt_bot_...` and mint
/// fresh short-lived OpenSSH User Certificate + X.509 mTLS workload certificate & key.
pub async fn renew_bot_credentials(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<RenewBotCredentialsRequest>,
) -> ApiResult<Json<RenewBotCredentialsResponse>> {
    let raw_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("pkt_bot_") && t.len() > "pkt_bot_".len())
        .ok_or_else(|| {
            ApiError(AppError::Unauthorized(
                "missing or invalid bot Bearer token".into(),
            ))
        })?;

    let token_hash = sha256_bytes(raw_token.as_bytes());
    let bot = sqlx::query_as::<_, MachineBotRow>(
        "SELECT id, name, principal_username, allowed_principals, ttl_secs, \
                is_enabled, last_renewed_at, expires_at, created_at \
         FROM machine_bots \
         WHERE token_hash = $1 \
           AND is_enabled = TRUE \
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to look up machine bot: {e}"
        )))
    })?
    .ok_or_else(|| {
        ApiError(AppError::Unauthorized(
            "machine bot token is invalid, revoked, or expired".into(),
        ))
    })?;

    let ssh_public_key = req.ssh_public_key.trim();
    if ssh_public_key.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "ssh_public_key is required".into(),
        )));
    }

    let ttl_secs = u64::try_from(bot.ttl_secs)
        .unwrap_or(3600)
        .clamp(60, 86_400);
    let ssh_cert = state
        .ssh_ca
        .issue_client_ssh_cert(ssh_public_key, &bot.principal_username, bot.id, ttl_secs)
        .await
        .map_err(ApiError)?;

    let mut sans = vec![format!("{}.bot.picket.local", bot.name)];
    for san in &req.tls_sans {
        let trimmed = san.trim();
        if !trimmed.is_empty() && !sans.iter().any(|existing| existing == trimmed) {
            sans.push(trimmed.to_owned());
        }
    }
    let tls_cert = state
        .x509_ca
        .issue_server_cert(&sans, 1)
        .await
        .map_err(ApiError)?;

    let expires_at =
        DateTime::<Utc>::from_timestamp(i64::try_from(ssh_cert.valid_before_unix).unwrap_or(0), 0)
            .unwrap_or_else(|| Utc::now() + Duration::seconds(i64::from(bot.ttl_secs)));

    let _ = sqlx::query("UPDATE machine_bots SET last_renewed_at = NOW() WHERE id = $1")
        .bind(bot.id)
        .execute(&state.pool)
        .await;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: None,
            event_type: "bot.credentials.renew",
            target_type: "machine_bot",
            target_id: Some(&bot.id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "bot_name": bot.name,
                "principal": bot.principal_username,
                "ssh_key_id": ssh_cert.key_id,
                "tls_fingerprint": tls_cert.fingerprint_sha256,
                "tls_sans": sans,
                "ttl_secs": ttl_secs,
                "expires_at": expires_at,
            }),
        })
        .await;

    Ok(Json(RenewBotCredentialsResponse {
        bot_name: bot.name,
        principal: ssh_cert.principal,
        ssh_certificate: ssh_cert.certificate_openssh,
        ssh_ca_public_key: ssh_cert.ca_public_key,
        tls_cert_pem: tls_cert.cert_chain_pem,
        tls_key_pem: tls_cert.key_pem,
        ca_cert_pem: tls_cert.ca_cert_pem,
        expires_at,
    }))
}

fn generate_bot_token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    format!("pkt_bot_{}", hex::encode(bytes))
}

fn sha256_bytes(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

fn row_to_dto(row: MachineBotRow) -> MachineBotDto {
    let allowed_principals: Vec<String> =
        serde_json::from_value(row.allowed_principals).unwrap_or_default();
    MachineBotDto {
        id: row.id,
        name: row.name,
        principal_username: row.principal_username,
        allowed_principals,
        ttl_secs: row.ttl_secs,
        is_enabled: row.is_enabled,
        last_renewed_at: row.last_renewed_at,
        expires_at: row.expires_at,
        created_at: row.created_at,
    }
}
