use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use picket_api_types::{
    AccessRequestDto, CreateAccessRequestPayload, CreateWebhookChannelRequest,
    DecideAccessRequestPayload, WebhookChannelDto,
};
use picket_core::AppError;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ListJitQuery {
    pub status: Option<String>,
}

/// `GET /api/v1/jit/requests` — list JIT temporary access requests (admins/auditors see all; members see their own).
pub async fn list_requests(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    Query(query): Query<ListJitQuery>,
) -> ApiResult<Json<Vec<AccessRequestDto>>> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let list = state
        .jit
        .list_requests(&user, query.status.as_deref())
        .await?;
    Ok(Json(list))
}

/// `POST /api/v1/jit/requests` — submit a new JIT temporary privileged access request.
pub async fn create_request(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateAccessRequestPayload>,
) -> ApiResult<Json<AccessRequestDto>> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let created = state.jit.submit_request(&user, &req, &client_ip).await?;
    Ok(Json(created))
}

/// `POST /api/v1/jit/requests/{id}/approve` — approve a pending JIT request (admin only, self-approval forbidden).
pub async fn approve_request(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    payload: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<AccessRequestDto>> {
    let approver = state
        .repo
        .find_user_by_id(admin.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("approver not found".into())))?;
    let note = payload.map(|p| p.0.note).unwrap_or_default();
    let updated = state
        .jit
        .approve_request(&approver, id, &note, &client_ip)
        .await?;
    Ok(Json(updated))
}

/// `POST /api/v1/jit/requests/{id}/deny` — deny a pending JIT request (admin only).
pub async fn deny_request(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    payload: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<AccessRequestDto>> {
    let approver = state
        .repo
        .find_user_by_id(admin.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("approver not found".into())))?;
    let note = payload.map(|p| p.0.note).unwrap_or_default();
    let updated = state
        .jit
        .deny_request(&approver, id, &note, &client_ip)
        .await?;
    Ok(Json(updated))
}

/// `POST /api/v1/jit/requests/{id}/revoke` — revoke an approved JIT ticket and terminate active matching sessions.
pub async fn revoke_request(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    payload: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<AccessRequestDto>> {
    let revoker = state
        .repo
        .find_user_by_id(admin.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("revoker not found".into())))?;
    let note = payload.map(|p| p.0.note).unwrap_or_default();
    let updated = state
        .jit
        .revoke_request(&revoker, id, &note, &client_ip)
        .await?;
    Ok(Json(updated))
}

/// `GET /api/v1/webhooks` — list configured notification webhook channels (admin only).
pub async fn list_webhooks(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<WebhookChannelDto>>> {
    let channels = state.jit.webhooks().list_channels().await?;
    Ok(Json(channels))
}

/// `POST /api/v1/webhooks` — create a Vault-sealed webhook channel (WeCom / Feishu / DingTalk / Generic HMAC).
pub async fn create_webhook(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<CreateWebhookChannelRequest>,
) -> ApiResult<Json<WebhookChannelDto>> {
    let created = state.jit.webhooks().create_channel(admin.id, &req).await?;
    Ok(Json(created))
}

/// `DELETE /api/v1/webhooks/{id}` — remove a webhook notification channel.
pub async fn delete_webhook(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    state.jit.webhooks().delete_channel(id).await?;
    Ok(StatusCode::NO_CONTENT)
}
