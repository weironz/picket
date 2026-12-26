use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use picket_api_types::{
    CreateMcpTokenRequest, CreateMcpTokenResponse, DecideAccessRequestPayload, DraftPolicyRequest,
    DraftPolicyResponse, McpApprovalDto, McpTokenDto,
};
use picket_core::AppError;
use picket_mcp::{JsonRpcRequest, draft_cedar_policy_from_nl, handle_json_rpc};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser};
use crate::state::AppState;

/// `POST /api/v1/mcp` — Streamable HTTP JSON-RPC 2.0 MCP endpoint authenticated via `Authorization: Bearer pkt_mcp_...`.
pub async fn mcp_rpc(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<JsonRpcRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| {
            ApiError(AppError::Unauthorized(
                "missing Authorization: Bearer pkt_mcp_... header".into(),
            ))
        })?;

    let auth = state.mcp.tokens().authenticate_bearer(bearer).await?;
    let resp = handle_json_rpc(&state.mcp, &auth, req, &client_ip).await;
    Ok(Json(resp))
}

/// `GET /api/v1/mcp/tokens` — list AI Agent MCP tokens (admins/auditors see all; members see tokens they sponsor).
pub async fn list_tokens(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
) -> ApiResult<Json<Vec<McpTokenDto>>> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let tokens = state.mcp.tokens().list_tokens(&user).await?;
    Ok(Json(tokens))
}

/// `POST /api/v1/mcp/tokens` — issue a sponsor-bound MCP Bearer token for an `ai_agent`.
pub async fn create_token(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateMcpTokenRequest>,
) -> ApiResult<Json<CreateMcpTokenResponse>> {
    let sponsor = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("sponsor user not found".into())))?;
    let created = state
        .mcp
        .tokens()
        .issue_token(&sponsor, &req, &client_ip)
        .await?;
    Ok(Json(created))
}

/// `DELETE /api/v1/mcp/tokens/{id}` — revoke an MCP token immediately.
pub async fn revoke_token(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    state
        .mcp
        .tokens()
        .revoke_token(&user, id, &client_ip)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/mcp/approvals` — list pending/decided MCP write human-in-the-loop approvals.
pub async fn list_approvals(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
) -> ApiResult<Json<Vec<McpApprovalDto>>> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let list = state.mcp.list_approvals(&user).await?;
    Ok(Json(list))
}

/// `POST /api/v1/mcp/approvals/{id}/approve` — approve an AI agent's pending write command.
pub async fn approve_write(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    payload: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<McpApprovalDto>> {
    let decider = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let note = payload.map(|p| p.0.note).unwrap_or_default();
    let dto = state
        .mcp
        .decide_approval(&decider, id, true, &note, &client_ip)
        .await?;
    Ok(Json(dto))
}

/// `POST /api/v1/mcp/approvals/{id}/deny` — deny an AI agent's pending write command.
pub async fn deny_write(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    payload: Option<Json<DecideAccessRequestPayload>>,
) -> ApiResult<Json<McpApprovalDto>> {
    let decider = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let note = payload.map(|p| p.0.note).unwrap_or_default();
    let dto = state
        .mcp
        .decide_approval(&decider, id, false, &note, &client_ip)
        .await?;
    Ok(Json(dto))
}

/// `POST /api/v1/policies/draft` — draft a Cedar policy from natural language, always verified against Cedar schema.
pub async fn draft_policy(
    AdminUser(_admin): AdminUser,
    Json(req): Json<DraftPolicyRequest>,
) -> ApiResult<Json<DraftPolicyResponse>> {
    let draft = draft_cedar_policy_from_nl(&req.prompt).await;
    Ok(Json(draft))
}
