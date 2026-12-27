use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use picket_api_types::{PqcMode, PqcPolicyDto, UpdatePqcPolicyRequest};
use picket_core::AppError;
use picket_db::NewAuditEvent;
use picket_gateway_ssh::pqc_kex_algorithm_names;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, CurrentUser};
use crate::state::AppState;

/// Load the persisted global PQC SSH KEX policy mode from `system_settings`.
pub async fn load_global_pqc_mode(state: &AppState) -> PqcMode {
    let val: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'pqc_policy'")
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    val.and_then(|v| {
        v.get("ssh_kex_mode")
            .and_then(|s| s.as_str())
            .map(PqcMode::parse)
    })
    .unwrap_or(PqcMode::Preferred)
}

/// `GET /api/v1/settings/pqc`
pub async fn get_pqc_policy(
    State(state): State<AppState>,
    CurrentUser(_user): CurrentUser,
) -> ApiResult<Json<PqcPolicyDto>> {
    let row: Option<(serde_json::Value, DateTime<Utc>)> =
        sqlx::query_as("SELECT value, updated_at FROM system_settings WHERE key = 'pqc_policy'")
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("failed to read PQC policy: {e}"))))?;

    let (mode, updated_at) = match row {
        Some((val, ts)) => {
            let m = val
                .get("ssh_kex_mode")
                .and_then(|s| s.as_str())
                .map(PqcMode::parse)
                .unwrap_or(PqcMode::Preferred);
            (m, Some(ts))
        }
        None => (PqcMode::Preferred, None),
    };

    Ok(Json(PqcPolicyDto {
        ssh_kex_mode: mode,
        algorithms: pqc_kex_algorithm_names(mode.as_str()),
        tls_pqc_enabled: true,
        updated_at,
    }))
}

/// `PUT /api/v1/settings/pqc`
pub async fn update_pqc_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<UpdatePqcPolicyRequest>,
) -> ApiResult<Json<PqcPolicyDto>> {
    let payload = serde_json::json!({
        "ssh_kex_mode": req.ssh_kex_mode.as_str(),
    });
    let updated_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO system_settings (key, value, updated_at) \
         VALUES ('pqc_policy', $1, NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW() \
         RETURNING updated_at",
    )
    .bind(&payload)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("failed to save PQC policy: {e}"))))?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "settings.pqc_update",
            target_type: "system_settings",
            target_id: Some("pqc_policy"),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: payload,
        })
        .await;

    Ok(Json(PqcPolicyDto {
        ssh_kex_mode: req.ssh_kex_mode,
        algorithms: pqc_kex_algorithm_names(req.ssh_kex_mode.as_str()),
        tls_pqc_enabled: true,
        updated_at: Some(updated_at),
    }))
}
