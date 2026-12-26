use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use chrono::{Timelike, Utc};
use picket_api_types::{CreateTicketRequest, CreateTicketResponse};
use picket_core::AppError;
use picket_db::NewAuditEvent;
use picket_policy::{EvalContext, EvalResource};

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, VerifiedUser, to_eval_principal};
use crate::state::AppState;

const TICKET_TTL_SECS: i64 = 30;

/// `POST /api/v1/sessions/ticket` — authorizes via Cedar and issues a 30-second one-time WS ticket.
pub async fn create_ticket(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateTicketRequest>,
) -> ApiResult<Json<CreateTicketResponse>> {
    let asset = state
        .repo
        .find_asset_by_id(req.asset_id)
        .await?
        .ok_or_else(|| ApiError(AppError::NotFound("asset not found".into())))?;

    let account = state
        .repo
        .find_asset_account_by_id(req.asset_account_id)
        .await?
        .filter(|acc| acc.asset_id == asset.id)
        .ok_or_else(|| ApiError(AppError::NotFound("asset account not found".into())))?;

    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let eval_principal = to_eval_principal(&principal);
    let eval_resource = EvalResource {
        asset_id: asset.id,
        asset_name: asset.name.clone(),
        env: asset.env.clone(),
        protocol: asset.protocol.clone(),
        os_account: account.os_username.clone(),
        tags,
    };
    let has_approved_ticket = state
        .repo
        .has_active_jit_ticket(principal.id, asset.id, &account.os_username, "ssh:connect")
        .await?;
    let eval_ctx = EvalContext {
        client_ip: client_ip.clone(),
        mfa_verified: principal.mfa_verified,
        local_hour: i64::from(Utc::now().hour()),
        has_approved_ticket,
    };

    let decision = state
        .policy_evaluator
        .authorize(&eval_principal, "ssh:connect", &eval_resource, &eval_ctx)
        .await?;

    if !decision.is_allowed() {
        let _ = state
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(principal.id),
                event_type: "session.ticket.deny",
                target_type: "asset",
                target_id: Some(&asset.name),
                client_ip: Some(&client_ip),
                decision: "deny",
                detail: serde_json::json!({
                    "os_username": account.os_username,
                    "protocol": asset.protocol,
                }),
            })
            .await;
        return Err(ApiError(AppError::Forbidden(
            "Cedar policy denied ssh:connect for this asset account".into(),
        )));
    }

    let issued = state
        .ticket_store
        .issue_ticket(
            principal.id,
            asset.id,
            account.id,
            &client_ip,
            TICKET_TTL_SECS,
        )
        .await?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "session.ticket.issue",
            target_type: "asset",
            target_id: Some(&asset.name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "asset_id": asset.id,
                "account_id": account.id,
                "os_username": account.os_username,
            }),
        })
        .await;

    let ws_url = format!("/api/v1/ws/ssh?ticket={}", issued.raw_ticket);
    Ok(Json(CreateTicketResponse {
        ticket: issued.raw_ticket,
        expires_at: issued.expires_at,
        ws_url,
    }))
}
