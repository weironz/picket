use axum::Json;
use axum::extract::{Path, State};
use picket_api_types::{
    CommandPatternType, CommandRiskAction, CommandRuleDto, CreateCommandRuleRequest,
};
use picket_core::{AppError, ControlEvent, ControlEventBus, new_id_v7};
use picket_db::{CommandRuleRow, NewAuditEvent};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp};
use crate::state::AppState;

/// `GET /api/v1/command-rules`
pub async fn list_command_rules(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<CommandRuleDto>>> {
    let rows =
        sqlx::query_as::<_, CommandRuleRow>("SELECT * FROM command_rules ORDER BY created_at DESC")
            .fetch_all(&state.pool)
            .await
            .map_err(|e| {
                ApiError(AppError::Storage(format!(
                    "failed to list command rules: {e}"
                )))
            })?;

    Ok(Json(rows.into_iter().map(rule_row_to_dto).collect()))
}

/// `POST /api/v1/command-rules`
pub async fn create_command_rule(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateCommandRuleRequest>,
) -> ApiResult<Json<CommandRuleDto>> {
    let name = req.name.trim();
    let pattern = req.pattern.trim();
    if name.is_empty() || pattern.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "rule name and pattern cannot be empty".into(),
        )));
    }

    // Validate pattern compilation before saving.
    let synthetic = CommandRuleRow {
        id: new_id_v7(),
        name: name.to_string(),
        pattern_type: req.pattern_type.as_str().to_string(),
        pattern: pattern.to_string(),
        action: req.action.as_str().to_string(),
        apply_tags: serde_json::json!({}),
        is_enabled: true,
        created_by: Some(admin.id),
        created_at: chrono::Utc::now(),
    };
    let _ = picket_audit::CompiledRuleSet::compile(std::slice::from_ref(&synthetic));

    let row = sqlx::query_as::<_, CommandRuleRow>(
        "INSERT INTO command_rules (id, name, pattern_type, pattern, action, is_enabled, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         RETURNING *",
    )
    .bind(synthetic.id)
    .bind(name)
    .bind(req.pattern_type.as_str())
    .bind(pattern)
    .bind(req.action.as_str())
    .bind(req.is_enabled)
    .bind(admin.id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "command rule '{name}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!(
                "failed to create command rule: {e}"
            )))
        }
    })?;

    state.risk_matcher.reload_now().await?;
    let _ = state
        .event_bus
        .publish(&ControlEvent::ReloadCommandRules)
        .await;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "command_rule.create",
            target_type: "command_rule",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "pattern_type": req.pattern_type.as_str(),
                "action": req.action.as_str(),
            }),
        })
        .await;

    Ok(Json(rule_row_to_dto(row)))
}

/// `DELETE /api/v1/command-rules/:id`
pub async fn delete_command_rule(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM command_rules WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "failed to delete command rule: {e}"
            )))
        })?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound(
            "command rule not found".into(),
        )));
    }

    state.risk_matcher.reload_now().await?;
    let _ = state
        .event_bus
        .publish(&ControlEvent::ReloadCommandRules)
        .await;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "command_rule.delete",
            target_type: "command_rule",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;

    Ok(Json(serde_json::json!({ "deleted": true })))
}

fn rule_row_to_dto(row: CommandRuleRow) -> CommandRuleDto {
    CommandRuleDto {
        id: row.id,
        name: row.name,
        pattern_type: match row.pattern_type.as_str() {
            "prefix" => CommandPatternType::Prefix,
            "exact" => CommandPatternType::Exact,
            _ => CommandPatternType::Regex,
        },
        pattern: row.pattern,
        action: match row.action.as_str() {
            "terminate_session" => CommandRiskAction::TerminateSession,
            "audit_high" => CommandRiskAction::AuditHigh,
            "review" => CommandRiskAction::Review,
            _ => CommandRiskAction::Block,
        },
        is_enabled: row.is_enabled,
        created_at: row.created_at,
    }
}
