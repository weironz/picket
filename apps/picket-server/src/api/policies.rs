use axum::Json;
use axum::extract::{Path, State};
use picket_api_types::{
    PolicyDto, SimulatePolicyRequest, SimulatePolicyResponse, UpsertPolicyRequest,
};
use picket_core::{AppError, ControlEvent, ControlEventBus, new_id_v7};
use picket_db::{NewAuditEvent, PolicyRow};
use picket_policy::{simulate_policy, validate_policy_source};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp};
use crate::state::AppState;

/// `GET /api/v1/policies`
pub async fn list_policies(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<PolicyDto>>> {
    let rows = sqlx::query_as::<_, PolicyRow>("SELECT * FROM policies ORDER BY created_at ASC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to list policies: {e}"))))?;

    Ok(Json(rows.into_iter().map(policy_row_to_dto).collect()))
}

/// `POST /api/v1/policies`
pub async fn create_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<UpsertPolicyRequest>,
) -> ApiResult<Json<PolicyDto>> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "policy name cannot be empty".into(),
        )));
    }
    // Compile-time static validation against Picket's official Cedar schema.
    validate_policy_source(name, &req.cedar_text)?;

    let id = new_id_v7();
    let row = sqlx::query_as::<_, PolicyRow>(
        "INSERT INTO policies (id, name, description, cedar_text, is_enabled, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(req.description.trim())
    .bind(&req.cedar_text)
    .bind(req.is_enabled)
    .bind(admin.id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "policy '{name}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!("failed to create policy: {e}")))
        }
    })?;

    state.policy_evaluator.invalidate().await;
    let _ = state
        .event_bus
        .publish(&ControlEvent::ReloadPolicies { version: 0 })
        .await;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "policy.create",
            target_type: "policy",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "is_enabled": req.is_enabled }),
        })
        .await;

    Ok(Json(policy_row_to_dto(row)))
}

/// `PUT /api/v1/policies/:id`
pub async fn update_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    Json(req): Json<UpsertPolicyRequest>,
) -> ApiResult<Json<PolicyDto>> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "policy name cannot be empty".into(),
        )));
    }
    validate_policy_source(name, &req.cedar_text)?;

    let row = sqlx::query_as::<_, PolicyRow>(
        "UPDATE policies \
         SET name = $2, description = $3, cedar_text = $4, is_enabled = $5, \
             version = version + 1, updated_at = NOW() \
         WHERE id = $1 \
         RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(req.description.trim())
    .bind(&req.cedar_text)
    .bind(req.is_enabled)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("failed to update policy: {e}"))))?
    .ok_or_else(|| ApiError(AppError::NotFound("policy not found".into())))?;

    state.policy_evaluator.invalidate().await;
    let _ = state
        .event_bus
        .publish(&ControlEvent::ReloadPolicies { version: 0 })
        .await;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "policy.update",
            target_type: "policy",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "version": row.version, "is_enabled": row.is_enabled }),
        })
        .await;

    Ok(Json(policy_row_to_dto(row)))
}

/// `DELETE /api/v1/policies/:id`
pub async fn delete_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM policies WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to delete policy: {e}"))))?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound("policy not found".into())));
    }

    state.policy_evaluator.invalidate().await;
    let _ = state
        .event_bus
        .publish(&ControlEvent::ReloadPolicies { version: 0 })
        .await;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "policy.delete",
            target_type: "policy",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;

    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// `POST /api/v1/policies/simulate`
pub async fn simulate(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Json(req): Json<SimulatePolicyRequest>,
) -> ApiResult<Json<SimulatePolicyResponse>> {
    let resp = simulate_policy(&state.repo, &state.policy_evaluator, &req).await?;
    Ok(Json(resp))
}

fn policy_row_to_dto(row: PolicyRow) -> PolicyDto {
    PolicyDto {
        id: row.id,
        name: row.name,
        description: row.description,
        cedar_text: row.cedar_text,
        is_enabled: row.is_enabled,
        version: row.version,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}
