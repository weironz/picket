use std::collections::BTreeMap;

use axum::Json;
use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use chrono::{Timelike, Utc};
use picket_api_types::SftpEntryDto;
use picket_core::{AppError, new_id_v7};
use picket_db::NewAuditEvent;
use picket_iam::AuthenticatedPrincipal;
use picket_policy::{EvalContext, EvalResource};
use russh_sftp::client::SftpSession;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, VerifiedUser, to_eval_principal};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct SftpPathQuery {
    #[serde(default = "default_sftp_path")]
    pub path: String,
}

fn default_sftp_path() -> String {
    ".".to_string()
}

/// Authorize via Cedar (`sftp:read` or `sftp:write`) and establish a transient upstream SFTP session.
async fn open_authorized_sftp(
    state: &AppState,
    principal: &AuthenticatedPrincipal,
    client_ip: &str,
    asset_id: Uuid,
    account_id: Uuid,
    action: &str,
) -> Result<(SftpSession, String, String), AppError> {
    let asset = state
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .ok_or_else(|| AppError::NotFound("asset not found".into()))?;
    let account = state
        .repo
        .find_asset_account_by_id(account_id)
        .await?
        .filter(|a| a.asset_id == asset.id)
        .ok_or_else(|| AppError::NotFound("asset account not found".into()))?;

    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let eval_principal = to_eval_principal(principal);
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
        .has_active_jit_ticket(principal.id, asset.id, &account.os_username, action)
        .await?;
    let eval_ctx = EvalContext {
        client_ip: client_ip.to_string(),
        mfa_verified: principal.mfa_verified,
        local_hour: i64::from(Utc::now().hour()),
        has_approved_ticket,
    };

    let decision = state
        .policy_evaluator
        .authorize(&eval_principal, action, &eval_resource, &eval_ctx)
        .await?;
    if !decision.is_allowed() {
        let _ = state
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(principal.id),
                event_type: "sftp.policy.deny",
                target_type: "asset",
                target_id: Some(&asset.name),
                client_ip: Some(client_ip),
                decision: "deny",
                detail: serde_json::json!({ "action": action, "os_username": account.os_username }),
            })
            .await;
        return Err(AppError::Forbidden(format!(
            "Cedar policy denied {action} on '{}'",
            asset.name
        )));
    }

    let op_id = new_id_v7();
    let handle = state
        .upstream
        .connect_and_authenticate(op_id, &principal.username, &asset, &account, false)
        .await?;

    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| AppError::Protocol(format!("failed to open SFTP session channel: {e}")))?;
    channel.request_subsystem(true, "sftp").await.map_err(|e| {
        AppError::Protocol(format!("failed to request upstream SFTP subsystem: {e}"))
    })?;

    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| AppError::Protocol(format!("SFTP handshake failed: {e}")))?;

    Ok((sftp, asset.name, account.os_username))
}

/// `GET /api/v1/sftp/:asset_id/:account_id/ls?path=...`
pub async fn list_dir(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SftpPathQuery>,
) -> ApiResult<Json<Vec<SftpEntryDto>>> {
    let (sftp, asset_name, os_username) = open_authorized_sftp(
        &state,
        &principal,
        &client_ip,
        asset_id,
        account_id,
        "sftp:read",
    )
    .await?;

    let canonical_dir = sftp
        .canonicalize(&query.path)
        .await
        .unwrap_or_else(|_| query.path.clone());

    let read_dir = sftp
        .read_dir(&canonical_dir)
        .await
        .map_err(|e| ApiError(AppError::Protocol(format!("SFTP read_dir failed: {e}"))))?;

    let mut entries = Vec::new();
    for entry in read_dir {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let meta = entry.metadata();
        let is_dir = entry.file_type().is_dir();
        let full_path = if canonical_dir == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", canonical_dir.trim_end_matches('/'))
        };
        entries.push(SftpEntryDto {
            name,
            path: full_path,
            is_dir,
            size: meta.size.unwrap_or(0),
            modified_at: meta.mtime.map(i64::from),
            permissions: format!("{:o}", meta.permissions.unwrap_or(0) & 0o7777),
        });
    }
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    let _ = sftp.close().await;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "sftp.list",
            target_type: "asset",
            target_id: Some(&asset_name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "os_username": os_username,
                "path": canonical_dir,
                "count": entries.len(),
            }),
        })
        .await;

    Ok(Json(entries))
}

/// `GET /api/v1/sftp/:asset_id/:account_id/download?path=...` — zero-disk streaming download.
pub async fn download_file(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SftpPathQuery>,
) -> ApiResult<Response> {
    let (sftp, asset_name, os_username) = open_authorized_sftp(
        &state,
        &principal,
        &client_ip,
        asset_id,
        account_id,
        "sftp:read",
    )
    .await?;

    let remote_file = sftp
        .open(&query.path)
        .await
        .map_err(|e| ApiError(AppError::NotFound(format!("SFTP open failed: {e}"))))?;

    let filename = query
        .path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin")
        .replace('"', "_");

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "sftp.download",
            target_type: "asset",
            target_id: Some(&asset_name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "os_username": os_username,
                "path": query.path,
            }),
        })
        .await;

    // Stream directly from upstream SFTP file reader to HTTP response body without touching server disk.
    let stream = ReaderStream::new(remote_file);
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
    {
        headers.insert(CONTENT_DISPOSITION, disposition);
    }

    Ok((headers, Body::from_stream(stream)).into_response())
}

/// `POST /api/v1/sftp/:asset_id/:account_id/upload?path=...` — zero-disk streaming multipart upload.
pub async fn upload_file(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SftpPathQuery>,
    mut multipart: Multipart,
) -> ApiResult<Json<serde_json::Value>> {
    let (sftp, asset_name, os_username) = open_authorized_sftp(
        &state,
        &principal,
        &client_ip,
        asset_id,
        account_id,
        "sftp:write",
    )
    .await?;

    let base_dir = sftp
        .canonicalize(&query.path)
        .await
        .unwrap_or_else(|_| query.path.clone());

    let mut uploaded_files = Vec::new();
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError(AppError::BadRequest(format!("invalid multipart body: {e}"))))?
    {
        let raw_name = field.file_name().unwrap_or("upload.bin").to_string();
        let safe_name = raw_name
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .unwrap_or("upload.bin")
            .to_string();

        let target_path = if base_dir == "/" {
            format!("/{safe_name}")
        } else {
            format!("{}/{safe_name}", base_dir.trim_end_matches('/'))
        };

        let mut remote_file = sftp
            .create(&target_path)
            .await
            .map_err(|e| ApiError(AppError::Protocol(format!("SFTP create failed: {e}"))))?;

        let mut total_bytes: u64 = 0;
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| ApiError(AppError::BadRequest(format!("multipart read error: {e}"))))?
        {
            remote_file
                .write_all(&chunk)
                .await
                .map_err(|e| ApiError(AppError::Protocol(format!("SFTP write failed: {e}"))))?;
            total_bytes += chunk.len() as u64;
        }
        remote_file
            .shutdown()
            .await
            .map_err(|e| ApiError(AppError::Protocol(format!("SFTP flush failed: {e}"))))?;

        let _ = state
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(principal.id),
                event_type: "sftp.upload",
                target_type: "asset",
                target_id: Some(&asset_name),
                client_ip: Some(&client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "os_username": os_username,
                    "path": target_path,
                    "bytes": total_bytes,
                }),
            })
            .await;

        uploaded_files.push(serde_json::json!({
            "name": safe_name,
            "path": target_path,
            "bytes": total_bytes,
        }));
    }

    let _ = sftp.close().await;
    Ok(Json(serde_json::json!({ "uploaded": uploaded_files })))
}

/// `DELETE /api/v1/sftp/:asset_id/:account_id/rm?path=...`
pub async fn remove_path(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<SftpPathQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let (sftp, asset_name, os_username) = open_authorized_sftp(
        &state,
        &principal,
        &client_ip,
        asset_id,
        account_id,
        "sftp:write",
    )
    .await?;

    if let Err(file_err) = sftp.remove_file(&query.path).await {
        sftp.remove_dir(&query.path).await.map_err(|dir_err| {
            ApiError(AppError::Protocol(format!(
                "SFTP remove failed (file: {file_err}; dir: {dir_err})"
            )))
        })?;
    }
    let _ = sftp.close().await;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "sftp.remove",
            target_type: "asset",
            target_id: Some(&asset_name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "os_username": os_username,
                "path": query.path,
            }),
        })
        .await;

    Ok(Json(
        serde_json::json!({ "deleted": true, "path": query.path }),
    ))
}
