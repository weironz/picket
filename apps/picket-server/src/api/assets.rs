use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use picket_api_types::{
    AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, SecretType,
};
use picket_core::{AppError, PlainSecret, new_id_v7};
use picket_db::{AssetAccountRow, AssetRow, NewAuditEvent};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser};
use crate::state::AppState;

/// `GET /api/v1/assets` — returns all assets along with their non-secret account descriptors.
pub async fn list_assets(
    State(state): State<AppState>,
    VerifiedUser(_user): VerifiedUser,
) -> ApiResult<Json<Vec<AssetDto>>> {
    let assets = sqlx::query_as::<_, AssetRow>("SELECT * FROM assets ORDER BY env ASC, name ASC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to list assets: {e}"))))?;

    let accounts = sqlx::query_as::<_, AssetAccountRow>(
        "SELECT * FROM asset_accounts ORDER BY os_username ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to list asset accounts: {e}"
        )))
    })?;

    let mut accounts_by_asset: BTreeMap<Uuid, Vec<AssetAccountDto>> = BTreeMap::new();
    for acc in accounts {
        accounts_by_asset
            .entry(acc.asset_id)
            .or_default()
            .push(account_row_to_dto(&acc));
    }

    let result = assets
        .into_iter()
        .map(|a| {
            let accs = accounts_by_asset.remove(&a.id).unwrap_or_default();
            asset_row_to_dto(&a, accs)
        })
        .collect();
    Ok(Json(result))
}

/// `POST /api/v1/assets`
pub async fn create_asset(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateAssetRequest>,
) -> ApiResult<Json<AssetDto>> {
    let name = req.name.trim();
    let host = req.host.trim();
    if name.is_empty() || host.is_empty() || req.port == 0 {
        return Err(ApiError(AppError::BadRequest(
            "asset name, host, and valid port are required".into(),
        )));
    }

    let id = new_id_v7();
    let tags_json = serde_json::to_value(&req.tags).unwrap_or_else(|_| serde_json::json!({}));
    let custom_ca_pem = req
        .custom_ca_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let row = sqlx::query_as::<_, AssetRow>(
        "INSERT INTO assets \
         (id, name, protocol, host, port, auth_mode, agent_id, host_key_fingerprint, custom_ca_pem, pqc_mode, tags, env) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(req.protocol.as_str())
    .bind(host)
    .bind(i32::from(req.port))
    .bind(req.auth_mode.as_str())
    .bind(req.agent_id)
    .bind(req.host_key_fingerprint.as_deref())
    .bind(custom_ca_pem)
    .bind(req.pqc_mode.as_str())
    .bind(tags_json)
    .bind(req.env.as_str())
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!("asset '{name}' already exists")))
        } else {
            ApiError(AppError::Storage(format!("failed to create asset: {e}")))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset.create",
            target_type: "asset",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "host": host,
                "port": req.port,
                "auth_mode": req.auth_mode.as_str(),
                "agent_id": req.agent_id,
                "env": req.env.as_str(),
            }),
        })
        .await;

    Ok(Json(asset_row_to_dto(&row, Vec::new())))
}

/// `DELETE /api/v1/assets/:id`
pub async fn delete_asset(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM assets WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to delete asset: {e}"))))?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound("asset not found".into())));
    }
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset.delete",
            target_type: "asset",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// `POST /api/v1/assets/:id/accounts` — write-only credential ingestion sealed with Vault AAD.
pub async fn create_asset_account(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(asset_id): Path<Uuid>,
    Json(req): Json<CreateAssetAccountRequest>,
) -> ApiResult<Json<AssetAccountDto>> {
    let os_username = req.os_username.trim();
    if os_username.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "os_username cannot be empty".into(),
        )));
    }
    let _asset = state
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .ok_or_else(|| ApiError(AppError::NotFound("asset not found".into())))?;

    let account_id = new_id_v7();
    let (dek_id, ciphertext, nonce) = match req.secret_type {
        SecretType::NoneCa => (None, None, None),
        SecretType::Password | SecretType::SshKey | SecretType::BearerToken => {
            let plain_str = req
                .secret_plaintext
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError(AppError::BadRequest(
                        "secret_plaintext is required for password, ssh_key, or bearer_token accounts".into(),
                    ))
                })?;
            let secret = PlainSecret::new(plain_str);
            let sealed = state
                .vault
                .seal_account_secret(account_id, secret.expose_str())
                .await?;
            (
                Some(sealed.dek_id),
                Some(sealed.ciphertext),
                Some(sealed.nonce),
            )
        }
    };

    let row = sqlx::query_as::<_, AssetAccountRow>(
        "INSERT INTO asset_accounts \
         (id, asset_id, os_username, secret_type, dek_id, ciphertext, nonce) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         RETURNING *",
    )
    .bind(account_id)
    .bind(asset_id)
    .bind(os_username)
    .bind(req.secret_type.as_str())
    .bind(dek_id)
    .bind(ciphertext)
    .bind(nonce)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "account '{os_username}' already exists on this asset"
            )))
        } else {
            ApiError(AppError::Storage(format!(
                "failed to create asset account: {e}"
            )))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset_account.create",
            target_type: "asset_account",
            target_id: Some(&account_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "asset_id": asset_id,
                "os_username": os_username,
                "secret_type": req.secret_type.as_str(),
            }),
        })
        .await;

    Ok(Json(account_row_to_dto(&row)))
}

/// `DELETE /api/v1/assets/:id/accounts/:account_id`
pub async fn delete_asset_account(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM asset_accounts WHERE id = $1 AND asset_id = $2")
        .bind(account_id)
        .bind(asset_id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to delete account: {e}"))))?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound(
            "asset account not found".into(),
        )));
    }
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset_account.delete",
            target_type: "asset_account",
            target_id: Some(&account_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "asset_id": asset_id }),
        })
        .await;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

pub(crate) fn account_row_to_dto(row: &AssetAccountRow) -> AssetAccountDto {
    AssetAccountDto {
        id: row.id,
        asset_id: row.asset_id,
        os_username: row.os_username.clone(),
        secret_type: match row.secret_type.as_str() {
            "password" => SecretType::Password,
            "ssh_key" => SecretType::SshKey,
            "bearer_token" => SecretType::BearerToken,
            _ => SecretType::NoneCa,
        },
        has_secret: row.ciphertext.is_some(),
        created_at: row.created_at,
    }
}

pub(crate) fn asset_row_to_dto(row: &AssetRow, accounts: Vec<AssetAccountDto>) -> AssetDto {
    let tags: BTreeMap<String, String> =
        serde_json::from_value(row.tags.clone()).unwrap_or_default();
    AssetDto {
        id: row.id,
        name: row.name.clone(),
        protocol: match row.protocol.as_str() {
            "postgres" => AssetProtocol::Postgres,
            "mysql" => AssetProtocol::Mysql,
            "redis" => AssetProtocol::Redis,
            "k8s" => AssetProtocol::K8s,
            "rdp" => AssetProtocol::Rdp,
            "vnc" => AssetProtocol::Vnc,
            _ => AssetProtocol::Ssh,
        },
        host: row.host.clone(),
        port: u16::try_from(row.port).unwrap_or(22),
        auth_mode: match row.auth_mode.as_str() {
            "vault" => AssetAuthMode::Vault,
            _ => AssetAuthMode::SshCa,
        },
        agent_id: row.agent_id,
        env: match row.env.as_str() {
            "prod" => AssetEnv::Prod,
            "staging" => AssetEnv::Staging,
            _ => AssetEnv::Dev,
        },
        host_key_fingerprint: row.host_key_fingerprint.clone(),
        has_custom_ca: row
            .custom_ca_pem
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        pqc_mode: picket_api_types::PqcMode::parse(&row.pqc_mode),
        tags,
        accounts,
        created_at: row.created_at,
    }
}
