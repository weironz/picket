//! Real target remote password rotation engine (PostgreSQL / MySQL / SSH) + background scheduler.
//!
//! Atomicity guarantee: Picket ALWAYS applies the new password on the target asset FIRST and only
//! updates the Vault-sealed ciphertext after the target confirms success.

use chrono::{Duration, Utc};
use picket_core::{AppError, PlainSecret, new_id_v7};
use picket_db::{AssetAccountRow, AssetRow, NewAuditEvent};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Connection, PgConnection};
use tracing::{info, warn};
use uuid::Uuid;

use crate::state::AppState;

/// Apply a password change directly on the managed target (PostgreSQL, MySQL, or SSH Linux host).
pub async fn apply_password_rotation_to_target(
    state: &AppState,
    asset: &AssetRow,
    account: &AssetAccountRow,
    new_password: &str,
) -> Result<(), AppError> {
    let session_id = new_id_v7();
    match asset.protocol.as_str() {
        "postgres" => rotate_postgres_target(state, asset, account, new_password).await,
        "mysql" => rotate_mysql_target(state, asset, account, new_password, session_id).await,
        "ssh" => rotate_ssh_target(state, asset, account, new_password, session_id).await,
        other => Err(AppError::BadRequest(format!(
            "remote password rotation is not supported for protocol '{other}'"
        ))),
    }
}

async fn open_current_password(
    state: &AppState,
    account: &AssetAccountRow,
) -> Result<String, AppError> {
    let (Some(dek_id), Some(ct), Some(nonce)) = (
        account.dek_id,
        account.ciphertext.as_deref(),
        account.nonce.as_deref(),
    ) else {
        return Err(AppError::Config(
            "account has no existing Vault-sealed password for remote rotation".into(),
        ));
    };
    let secret = state
        .vault
        .open_account_secret(account.id, dek_id, ct, nonce)
        .await?;
    Ok(secret.expose_str().to_owned())
}

async fn rotate_postgres_target(
    state: &AppState,
    asset: &AssetRow,
    account: &AssetAccountRow,
    new_password: &str,
) -> Result<(), AppError> {
    let current_pw = open_current_password(state, account).await?;
    let opts = PgConnectOptions::new()
        .host(&asset.host)
        .port(u16::try_from(asset.port).unwrap_or(5432))
        .username(&account.os_username)
        .password(&current_pw)
        .database(&account.os_username)
        .ssl_mode(PgSslMode::Prefer);

    let mut conn = PgConnection::connect_with(&opts).await.map_err(|e| {
        AppError::Protocol(format!(
            "remote PG rotation connect failed ({}:{}): {e}",
            asset.host, asset.port
        ))
    })?;

    let safe_ident = account.os_username.replace('"', "\"\"");
    let safe_pw = new_password.replace('\'', "''");
    let sql = format!("ALTER USER \"{safe_ident}\" WITH PASSWORD '{safe_pw}'");
    sqlx::query(&sql)
        .execute(&mut conn)
        .await
        .map_err(|e| AppError::Protocol(format!("remote PG ALTER USER failed: {e}")))?;
    let _ = conn.close().await;
    Ok(())
}

async fn rotate_mysql_target(
    state: &AppState,
    asset: &AssetRow,
    account: &AssetAccountRow,
    new_password: &str,
    session_id: Uuid,
) -> Result<(), AppError> {
    let current_pw = open_current_password(state, account).await?;
    let mut stream =
        picket_gateway_db::dial_upstream_db_target(&state.tunnel_registry, asset, session_id)
            .await?;
    let safe_user = account.os_username.replace('\'', "''");
    let safe_pw = new_password.replace('\'', "''");
    let sql = format!("ALTER USER '{safe_user}'@'%' IDENTIFIED BY '{safe_pw}'");
    picket_gateway_db::execute_mysql_query(
        &mut stream,
        &account.os_username,
        &current_pw,
        None,
        &sql,
        1,
    )
    .await?;
    Ok(())
}

async fn rotate_ssh_target(
    state: &AppState,
    asset: &AssetRow,
    account: &AssetAccountRow,
    new_password: &str,
    session_id: Uuid,
) -> Result<(), AppError> {
    let handle = state
        .upstream
        .connect_and_authenticate(session_id, "picket-rotator", asset, account, false)
        .await?;
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| AppError::Protocol(format!("open SSH rotation channel failed: {e}")))?;

    // Single-quote shell escaping so arbitrary CSPRNG characters cannot inject shell tokens.
    let esc_user = account.os_username.replace('\'', "'\"'\"'");
    let esc_pw = new_password.replace('\'', "'\"'\"'");
    let cmd = format!("printf '%s:%s\\n' '{esc_user}' '{esc_pw}' | sudo -n chpasswd");
    channel
        .exec(true, cmd)
        .await
        .map_err(|e| AppError::Protocol(format!("exec remote chpasswd failed: {e}")))?;

    let mut exit_code: Option<u32> = None;
    let mut stderr_buf = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
            russh::ChannelMsg::ExtendedData { data, .. } => stderr_buf.extend_from_slice(&data),
            russh::ChannelMsg::Eof | russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "rotation complete", "en")
        .await;

    if exit_code != Some(0) {
        let err_txt = String::from_utf8_lossy(&stderr_buf);
        return Err(AppError::Protocol(format!(
            "remote SSH chpasswd failed (exit={exit_code:?}): {}",
            err_txt.trim()
        )));
    }
    Ok(())
}

/// Generate a strong CSPRNG password safe for SSH/PG/MySQL.
#[must_use]
pub fn generate_rotation_password(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_+";
    let mut raw = vec![0u8; len];
    rand::fill(raw.as_mut_slice());
    raw.into_iter()
        .map(|b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect()
}

#[derive(Debug, sqlx::FromRow)]
struct DueScheduleRow {
    id: Uuid,
    asset_id: Uuid,
    asset_account_id: Uuid,
    interval_hours: i32,
    apply_to_target: bool,
}

/// Execute all due enabled rotation schedules (called periodically by the background worker).
pub async fn run_due_rotation_schedules(state: &AppState) -> Result<usize, AppError> {
    let due = sqlx::query_as::<_, DueScheduleRow>(
        "SELECT id, asset_id, asset_account_id, interval_hours, apply_to_target \
         FROM rotation_schedules \
         WHERE is_enabled = TRUE AND next_run_at <= NOW() \
         ORDER BY next_run_at ASC LIMIT 20",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| AppError::Storage(format!("query due rotation_schedules failed: {e}")))?;

    let mut succeeded = 0usize;
    for sched in due {
        let next_run = Utc::now() + Duration::hours(i64::from(sched.interval_hours.max(1)));
        let outcome: Result<(), AppError> = async {
            let asset = state
                .repo
                .find_asset_by_id(sched.asset_id)
                .await?
                .ok_or_else(|| AppError::NotFound("scheduled asset missing".into()))?;
            let account = state
                .repo
                .find_asset_account_by_id(sched.asset_account_id)
                .await?
                .ok_or_else(|| AppError::NotFound("scheduled account missing".into()))?;

            let new_pw = generate_rotation_password(24);
            if sched.apply_to_target {
                apply_password_rotation_to_target(state, &asset, &account, &new_pw).await?;
            }
            let plain = PlainSecret::new(new_pw);
            let sealed = state
                .vault
                .seal_account_secret(account.id, plain.expose_str())
                .await?;
            sqlx::query(
                "UPDATE asset_accounts SET dek_id = $1, ciphertext = $2, nonce = $3 WHERE id = $4",
            )
            .bind(sealed.dek_id)
            .bind(sealed.ciphertext)
            .bind(sealed.nonce)
            .bind(account.id)
            .execute(&state.pool)
            .await
            .map_err(|e| AppError::Storage(format!("scheduled vault update failed: {e}")))?;

            let _ = state
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: None,
                    event_type: "asset_account.scheduled_rotate",
                    target_type: "asset_account",
                    target_id: Some(&account.id.to_string()),
                    client_ip: None,
                    decision: "allow",
                    detail: serde_json::json!({
                        "schedule_id": sched.id,
                        "asset_id": asset.id,
                        "apply_to_target": sched.apply_to_target,
                    }),
                })
                .await;
            Ok(())
        }
        .await;

        match outcome {
            Ok(()) => {
                succeeded += 1;
                info!(schedule_id = %sched.id, "scheduled credential rotation succeeded");
                let _ = sqlx::query(
                    "UPDATE rotation_schedules \
                     SET last_run_at = NOW(), next_run_at = $1, last_status = 'succeeded', last_error = NULL \
                     WHERE id = $2",
                )
                .bind(next_run)
                .bind(sched.id)
                .execute(&state.pool)
                .await;
            }
            Err(err) => {
                warn!(schedule_id = %sched.id, error = %err, "scheduled credential rotation failed; Vault unchanged");
                let _ = sqlx::query(
                    "UPDATE rotation_schedules \
                     SET last_run_at = NOW(), next_run_at = $1, last_status = 'failed', last_error = $2 \
                     WHERE id = $3",
                )
                .bind(next_run)
                .bind(err.to_string())
                .bind(sched.id)
                .execute(&state.pool)
                .await;
            }
        }
    }
    Ok(succeeded)
}
