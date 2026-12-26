use std::collections::BTreeMap;
use std::time::Instant;

use axum::Json;
use axum::extract::{Path, State};
use chrono::{DateTime, Timelike, Utc};
use picket_api_types::{WebSqlQueryRequest, WebSqlQueryResponse};
use picket_core::{AppError, new_id_v7};
use picket_db::{NewAuditEvent, SessionRow};
use picket_gateway_db::SqlRiskGuard;
use picket_policy::{EvalContext, EvalResource};
use sqlx::postgres::{PgConnectOptions, PgRow, PgSslMode};
use sqlx::{Column, Connection, PgConnection, Row, TypeInfo, ValueRef};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, VerifiedUser, to_eval_principal};
use crate::state::AppState;

/// `POST /api/v1/db/{asset_id}/{account_id}/query` — Zero-Trust Web SQL query workbench
/// with Cedar `db:query` + JIT + `SqlRiskGuard` + Vault credential autofill + automatic secret scrubbing.
pub async fn execute_web_sql(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<WebSqlQueryRequest>,
) -> ApiResult<Json<WebSqlQueryResponse>> {
    let sql = req.sql.trim();
    if sql.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "SQL query cannot be empty".into(),
        )));
    }
    let max_rows = req.max_rows.unwrap_or(200).clamp(1, 200);

    let asset = state
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .filter(|a| a.protocol == "postgres" || a.protocol == "mysql")
        .ok_or_else(|| {
            ApiError(AppError::NotFound(
                "PostgreSQL or MySQL asset not found".into(),
            ))
        })?;

    let account = state
        .repo
        .find_asset_account_by_id(account_id)
        .await?
        .filter(|a| a.asset_id == asset.id)
        .ok_or_else(|| ApiError(AppError::NotFound("database account not found".into())))?;

    // 1. Cedar `db:query` + live JIT ticket + AssetGroup check
    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let has_approved_ticket = state
        .repo
        .has_active_jit_ticket(principal.id, asset.id, &account.os_username, "db:query")
        .await?;

    let decision = state
        .policy_evaluator
        .authorize(
            &to_eval_principal(&principal),
            "db:query",
            &EvalResource {
                asset_id: asset.id,
                asset_name: asset.name.clone(),
                env: asset.env.clone(),
                protocol: asset.protocol.clone(),
                os_account: account.os_username.clone(),
                tags,
            },
            &EvalContext {
                client_ip: client_ip.clone(),
                mfa_verified: principal.mfa_verified,
                local_hour: i64::from(Utc::now().hour()),
                has_approved_ticket,
            },
        )
        .await?;

    if !decision.is_allowed() {
        let _ = state
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(principal.id),
                event_type: "web_sql.policy.deny",
                target_type: "asset",
                target_id: Some(&asset.name),
                client_ip: Some(&client_ip),
                decision: "deny",
                detail: serde_json::json!({ "account": account.os_username, "protocol": asset.protocol }),
            })
            .await;
        return Err(ApiError(AppError::Forbidden(format!(
            "Cedar policy denied db:query on {} asset '{}'",
            asset.protocol, asset.name
        ))));
    }

    // 2. Create audited session & evaluate SqlRiskGuard BEFORE touching upstream DB
    let session_id = new_id_v7();
    let started = Instant::now();
    state
        .repo
        .create_session(&SessionRow {
            id: session_id,
            user_id: principal.id,
            principal_type: principal.principal_type.as_str().to_owned(),
            sponsor_user_id: principal.sponsor_user_id,
            asset_id: asset.id,
            asset_account_id: Some(account.id),
            os_username: account.os_username.clone(),
            protocol: asset.protocol.clone(),
            client_source: "web".into(),
            client_ip: client_ip.clone(),
            gateway_node_id: state.node_id.clone(),
            status: "active".into(),
            ai_risk_summary: None,
            started_at: Utc::now(),
            ended_at: None,
            close_reason: None,
        })
        .await?;

    let verdict = SqlRiskGuard::evaluate(sql, &state.risk_matcher).await;
    state
        .command_writer
        .record(session_id, 0, "sql", sql.to_owned(), verdict.risk_action)
        .await;

    if verdict.blocked {
        let reason = verdict
            .reason
            .unwrap_or_else(|| "SQL blocked by Picket SQL Guard".into());
        let _ = state
            .repo
            .close_session(session_id, "closed", "blocked_sql")
            .await;
        return Err(ApiError(AppError::Forbidden(reason)));
    }

    // 3. Decrypt Vault password and execute query against PostgreSQL or MySQL
    let (Some(dek_id), Some(ct), Some(nonce)) = (
        account.dek_id,
        account.ciphertext.as_deref(),
        account.nonce.as_deref(),
    ) else {
        let _ = state
            .repo
            .close_session(session_id, "closed", "missing_vault_secret")
            .await;
        return Err(ApiError(AppError::Config(
            "database account has no Vault-sealed password".into(),
        )));
    };

    let db_name = req
        .database
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&account.os_username)
        .to_owned();

    let (columns, rows, truncated) = if asset.protocol == "mysql" {
        let db_password = {
            let secret = state
                .vault
                .open_account_secret(account.id, dek_id, ct, nonce)
                .await?;
            secret.expose_str().to_owned()
        };
        let mut stream =
            picket_gateway_db::dial_upstream_db_target(&state.tunnel_registry, &asset, session_id)
                .await?;
        let res = picket_gateway_db::execute_mysql_query(
            &mut stream,
            &account.os_username,
            &db_password,
            Some(db_name.as_str()),
            sql,
            max_rows,
        )
        .await?;
        let scrubbed_rows = res
            .rows
            .into_iter()
            .map(|r| {
                r.into_iter()
                    .map(|cell| picket_ai::scrub_sensitive_tokens(&cell))
                    .collect()
            })
            .collect();
        (res.columns, scrubbed_rows, res.truncated)
    } else {
        let opts = {
            let secret = state
                .vault
                .open_account_secret(account.id, dek_id, ct, nonce)
                .await?;
            PgConnectOptions::new()
                .host(&asset.host)
                .port(u16::try_from(asset.port).unwrap_or(5432))
                .username(&account.os_username)
                .password(secret.expose_str())
                .database(&db_name)
                .ssl_mode(PgSslMode::Prefer)
        };

        let mut conn = PgConnection::connect_with(&opts).await.map_err(|e| {
            ApiError(AppError::Protocol(format!(
                "failed to connect to upstream PostgreSQL '{}': {e}",
                asset.name
            )))
        })?;

        let result_tuple = {
            let pg_rows = sqlx::query(sql).fetch_all(&mut conn).await.map_err(|e| {
                ApiError(AppError::BadRequest(format!("PostgreSQL query error: {e}")))
            })?;

            let truncated = pg_rows.len() > max_rows;
            let columns: Vec<String> = pg_rows
                .first()
                .map(|r| r.columns().iter().map(|c| c.name().to_owned()).collect())
                .unwrap_or_default();

            let mut rows = Vec::with_capacity(pg_rows.len().min(max_rows));
            for r in pg_rows.iter().take(max_rows) {
                let mut row_vals = Vec::with_capacity(columns.len());
                for idx in 0..columns.len() {
                    let raw_text = format_pg_cell(r, idx);
                    let scrubbed_text = picket_ai::scrub_sensitive_tokens(&raw_text);
                    row_vals.push(scrubbed_text);
                }
                rows.push(row_vals);
            }
            (columns, rows, truncated)
        };
        let _ = conn.close().await;
        result_tuple
    };

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    let _ = state
        .repo
        .close_session(session_id, "closed", "web_sql_ok")
        .await;

    Ok(Json(WebSqlQueryResponse {
        session_id,
        row_count: rows.len(),
        columns,
        rows,
        truncated,
        elapsed_ms,
        scrubbed: true,
    }))
}

fn format_pg_cell(row: &PgRow, idx: usize) -> String {
    let Ok(raw) = row.try_get_raw(idx) else {
        return "NULL".to_owned();
    };
    if raw.is_null() {
        return "NULL".to_owned();
    }
    let ty = row.columns()[idx].type_info().name().to_ascii_uppercase();
    match ty.as_str() {
        "BOOL" => row
            .try_get::<bool, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<bool>".into()),
        "INT2" => row
            .try_get::<i16, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<int2>".into()),
        "INT4" => row
            .try_get::<i32, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<int4>".into()),
        "INT8" => row
            .try_get::<i64, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<int8>".into()),
        "FLOAT4" => row
            .try_get::<f32, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<float4>".into()),
        "FLOAT8" => row
            .try_get::<f64, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<float8>".into()),
        "UUID" => row
            .try_get::<Uuid, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<uuid>".into()),
        "TIMESTAMPTZ" => row
            .try_get::<DateTime<Utc>, _>(idx)
            .map(|v| v.to_rfc3339())
            .unwrap_or_else(|_| "<timestamptz>".into()),
        "JSON" | "JSONB" => row
            .try_get::<serde_json::Value, _>(idx)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "<json>".into()),
        _ => row
            .try_get::<String, _>(idx)
            .or_else(|_| raw.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|_| format!("<{ty}>")),
    }
}
