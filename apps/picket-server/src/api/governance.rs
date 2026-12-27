use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetGroupDto, AssetProtocol, BulkImportAssetsRequest,
    BulkImportAssetsResponse, CreateAssetGroupRequest, CreateAssetRequest,
    CreateSsoProviderRequest, RotateAccountSecretRequest, RotateAccountSecretResponse,
    SsoProviderDto, UpdateAssetGroupMembersRequest,
};
use picket_core::{AppError, PlainSecret, new_id_v7};
use picket_db::{AssetRow, NewAuditEvent};
use uuid::Uuid;

use crate::api::assets::asset_row_to_dto;
use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser};
use crate::state::AppState;

#[derive(Debug, sqlx::FromRow)]
struct AssetGroupRow {
    id: Uuid,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct AssetGroupMemberRow {
    group_id: Uuid,
    asset_id: Uuid,
}

#[derive(Debug, sqlx::FromRow)]
struct SsoProviderRow {
    id: Uuid,
    name: String,
    provider_type: String,
    issuer_url: String,
    client_id: String,
    redirect_url: String,
    default_role: String,
    auto_provision: bool,
    is_enabled: bool,
    created_at: DateTime<Utc>,
}

// ============================================================================
// Asset Groups (Cedar `Picket::AssetGroup`)
// ============================================================================

/// `GET /api/v1/asset-groups`
pub async fn list_asset_groups(
    State(state): State<AppState>,
    VerifiedUser(_user): VerifiedUser,
) -> ApiResult<Json<Vec<AssetGroupDto>>> {
    let groups = sqlx::query_as::<_, AssetGroupRow>("SELECT * FROM asset_groups ORDER BY name ASC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "failed to list asset groups: {e}"
            )))
        })?;

    let members = sqlx::query_as::<_, AssetGroupMemberRow>(
        "SELECT group_id, asset_id FROM asset_group_members",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to list asset group members: {e}"
        )))
    })?;

    let mut by_group: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    for m in members {
        by_group.entry(m.group_id).or_default().push(m.asset_id);
    }

    let out = groups
        .into_iter()
        .map(|g| AssetGroupDto {
            id: g.id,
            name: g.name,
            description: g.description,
            asset_ids: by_group.remove(&g.id).unwrap_or_default(),
            created_at: g.created_at,
        })
        .collect();
    Ok(Json(out))
}

/// `POST /api/v1/asset-groups`
pub async fn create_asset_group(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateAssetGroupRequest>,
) -> ApiResult<Json<AssetGroupDto>> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "asset group name cannot be empty".into(),
        )));
    }
    let id = new_id_v7();
    let row = sqlx::query_as::<_, AssetGroupRow>(
        "INSERT INTO asset_groups (id, name, description) VALUES ($1, $2, $3) RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(req.description.trim())
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "asset group '{name}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!(
                "failed to create asset group: {e}"
            )))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset_group.create",
            target_type: "asset_group",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "group_id": id }),
        })
        .await;

    Ok(Json(AssetGroupDto {
        id: row.id,
        name: row.name,
        description: row.description,
        asset_ids: Vec::new(),
        created_at: row.created_at,
    }))
}

/// `PUT /api/v1/asset-groups/{id}/members`
pub async fn update_asset_group_members(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(group_id): Path<Uuid>,
    Json(req): Json<UpdateAssetGroupMembersRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("tx begin failed: {e}"))))?;

    sqlx::query("DELETE FROM asset_group_members WHERE group_id = $1")
        .bind(group_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "clear group members failed: {e}"
            )))
        })?;

    for asset_id in &req.asset_ids {
        sqlx::query(
            "INSERT INTO asset_group_members (group_id, asset_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(asset_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("insert group member failed: {e}"))))?;
    }

    tx.commit()
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("tx commit failed: {e}"))))?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset_group.members.update",
            target_type: "asset_group",
            target_id: Some(&group_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "member_count": req.asset_ids.len() }),
        })
        .await;

    Ok(Json(
        serde_json::json!({ "group_id": group_id, "member_count": req.asset_ids.len() }),
    ))
}

/// `DELETE /api/v1/asset-groups/{id}`
pub async fn delete_asset_group(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(group_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let res = sqlx::query("DELETE FROM asset_groups WHERE id = $1")
        .bind(group_id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("delete asset group failed: {e}"))))?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound("asset group not found".into())));
    }
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset_group.delete",
            target_type: "asset_group",
            target_id: Some(&group_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// Bulk Asset Import (CSV / JSON) & Export
// ============================================================================

/// `POST /api/v1/assets/import` — batch import assets from CSV (`name,protocol,host,port,env,auth_mode`) or JSON array.
pub async fn bulk_import_assets(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<BulkImportAssetsRequest>,
) -> ApiResult<Json<BulkImportAssetsResponse>> {
    let items: Vec<CreateAssetRequest> = match req.format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::from_str(&req.payload).map_err(|e| {
            ApiError(AppError::BadRequest(format!(
                "invalid JSON asset array: {e}"
            )))
        })?,
        "csv" => parse_assets_csv(&req.payload)?,
        other => {
            return Err(ApiError(AppError::BadRequest(format!(
                "unsupported import format '{other}': expected 'csv' or 'json'"
            ))));
        }
    };

    let mut imported = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();

    for item in items {
        let name = item.name.trim();
        let host = item.host.trim();
        if name.is_empty() || host.is_empty() || item.port == 0 {
            skipped += 1;
            errors.push(format!("invalid row: name='{name}' host='{host}'"));
            continue;
        }
        let tags_json = serde_json::to_value(&item.tags).unwrap_or_else(|_| serde_json::json!({}));
        let res = sqlx::query(
            "INSERT INTO assets \
             (id, name, protocol, host, port, auth_mode, agent_id, host_key_fingerprint, tags, env) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(new_id_v7())
        .bind(name)
        .bind(item.protocol.as_str())
        .bind(host)
        .bind(i32::from(item.port))
        .bind(item.auth_mode.as_str())
        .bind(item.agent_id)
        .bind(item.host_key_fingerprint.as_deref())
        .bind(tags_json)
        .bind(item.env.as_str())
        .execute(&state.pool)
        .await;

        match res {
            Ok(r) if r.rows_affected() > 0 => imported += 1,
            Ok(_) => skipped += 1,
            Err(e) => {
                skipped += 1;
                errors.push(format!("{name}: {e}"));
            }
        }
    }

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset.bulk_import",
            target_type: "asset",
            target_id: None,
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "format": req.format,
                "imported": imported,
                "skipped": skipped,
            }),
        })
        .await;

    Ok(Json(BulkImportAssetsResponse {
        imported,
        skipped,
        errors,
    }))
}

/// `GET /api/v1/assets/export` — export all managed asset metadata (never includes secrets).
pub async fn export_assets(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<AssetDto>>> {
    let rows = sqlx::query_as::<_, AssetRow>("SELECT * FROM assets ORDER BY env ASC, name ASC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to export assets: {e}"))))?;
    Ok(Json(
        rows.into_iter()
            .map(|r| asset_row_to_dto(&r, Vec::new()))
            .collect(),
    ))
}

fn parse_assets_csv(csv_text: &str) -> Result<Vec<CreateAssetRequest>, ApiError> {
    let mut out = Vec::new();
    for (idx, raw_line) in csv_text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if idx == 0 && line.to_ascii_lowercase().starts_with("name,") {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() < 3 {
            return Err(ApiError(AppError::BadRequest(format!(
                "CSV line {} requires at least name,protocol,host",
                idx + 1
            ))));
        }
        let protocol = match cols[1].to_ascii_lowercase().as_str() {
            "postgres" | "pg" => AssetProtocol::Postgres,
            "mysql" => AssetProtocol::Mysql,
            "redis" => AssetProtocol::Redis,
            "k8s" | "kubernetes" => AssetProtocol::K8s,
            "rdp" => AssetProtocol::Rdp,
            "vnc" => AssetProtocol::Vnc,
            _ => AssetProtocol::Ssh,
        };
        let default_port = match protocol {
            AssetProtocol::Postgres => 5432,
            AssetProtocol::Mysql => 3306,
            AssetProtocol::Redis => 6379,
            AssetProtocol::K8s => 6443,
            AssetProtocol::Rdp => 3389,
            AssetProtocol::Vnc => 5900,
            AssetProtocol::Ssh => 22,
        };
        let port = cols
            .get(3)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        let env = match cols.get(4).map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("prod") => AssetEnv::Prod,
            Some("staging") => AssetEnv::Staging,
            _ => AssetEnv::Dev,
        };
        let auth_mode = match cols.get(5).map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("vault") => AssetAuthMode::Vault,
            Some("ssh_ca") => AssetAuthMode::SshCa,
            _ if protocol == AssetProtocol::Ssh => AssetAuthMode::SshCa,
            _ => AssetAuthMode::Vault,
        };
        out.push(CreateAssetRequest {
            name: cols[0].to_owned(),
            protocol,
            host: cols[2].to_owned(),
            port,
            auth_mode,
            agent_id: None,
            env,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        });
    }
    Ok(out)
}

// ============================================================================
// Vault Credential Rotation
// ============================================================================

/// `POST /api/v1/assets/{id}/accounts/{account_id}/rotate` — rotate Vault-sealed secret (manual or CSPRNG generated).
pub async fn rotate_account_secret(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    body: Option<Json<RotateAccountSecretRequest>>,
) -> ApiResult<Json<RotateAccountSecretResponse>> {
    let account = state
        .repo
        .find_asset_account_by_id(account_id)
        .await?
        .filter(|a| a.asset_id == asset_id)
        .ok_or_else(|| ApiError(AppError::NotFound("asset account not found".into())))?;

    if account.secret_type == "none_ca" {
        return Err(ApiError(AppError::BadRequest(
            "SSH CA ephemeral-cert accounts do not store static secrets to rotate".into(),
        )));
    }

    let asset = state
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .ok_or_else(|| ApiError(AppError::NotFound("asset not found".into())))?;

    let req_inner = body.map(|b| b.0).unwrap_or_default();
    let apply_to_target = req_inner.apply_to_target;
    let provided = req_inner.new_secret.filter(|s| !s.trim().is_empty());
    let (rotation_mode, secret_str) = match provided {
        Some(s) => ("manual".to_owned(), s),
        None => (
            "auto_generated".to_owned(),
            crate::rotation::generate_rotation_password(24),
        ),
    };
    let secret_length = secret_str.len();

    // Atomic remote-first guarantee: apply to target OS/DB BEFORE overwriting Vault ciphertext.
    if apply_to_target {
        crate::rotation::apply_password_rotation_to_target(&state, &asset, &account, &secret_str)
            .await?;
    }

    let plain = PlainSecret::new(secret_str);
    let sealed = state
        .vault
        .seal_account_secret(account.id, plain.expose_str())
        .await?;

    sqlx::query("UPDATE asset_accounts SET dek_id = $1, ciphertext = $2, nonce = $3 WHERE id = $4")
        .bind(sealed.dek_id)
        .bind(sealed.ciphertext)
        .bind(sealed.nonce)
        .bind(account.id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to rotate secret: {e}"))))?;

    let rotated_at = Utc::now();
    let _ = sqlx::query(
        "INSERT INTO credential_rotation_logs \
         (id, asset_id, asset_account_id, rotated_by, rotation_mode, status, detail, rotated_at) \
         VALUES ($1, $2, $3, $4, $5, 'succeeded', $6, $7)",
    )
    .bind(new_id_v7())
    .bind(asset_id)
    .bind(account.id)
    .bind(admin.id)
    .bind(&rotation_mode)
    .bind(format!(
        "Rotated secret ({secret_length} bytes, apply_to_target={apply_to_target})"
    ))
    .bind(rotated_at)
    .execute(&state.pool)
    .await;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "asset_account.rotate",
            target_type: "asset_account",
            target_id: Some(&account.id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "asset_id": asset_id,
                "os_username": account.os_username,
                "rotation_mode": rotation_mode,
                "apply_to_target": apply_to_target,
            }),
        })
        .await;

    Ok(Json(RotateAccountSecretResponse {
        account_id: account.id,
        rotation_mode,
        secret_length,
        applied_to_target: apply_to_target,
        rotated_at,
    }))
}

// ============================================================================
// Enterprise SSO Providers (OIDC / Keycloak / Feishu / WeCom / DingTalk)
// ============================================================================

/// `GET /api/v1/sso/providers`
pub async fn list_sso_providers(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<SsoProviderDto>>> {
    let rows = sqlx::query_as::<_, SsoProviderRow>(
        "SELECT id, name, provider_type, issuer_url, client_id, redirect_url, \
                default_role, auto_provision, is_enabled, created_at \
         FROM sso_providers ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("list sso providers failed: {e}"))))?;

    Ok(Json(rows.into_iter().map(sso_row_to_dto).collect()))
}

/// `POST /api/v1/sso/providers`
pub async fn create_sso_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateSsoProviderRequest>,
) -> ApiResult<Json<SsoProviderDto>> {
    let name = req.name.trim();
    let provider_type = req.provider_type.trim().to_ascii_lowercase();
    let issuer_url = req.issuer_url.trim();
    let client_id = req.client_id.trim();
    if name.is_empty()
        || issuer_url.is_empty()
        || client_id.is_empty()
        || req.client_secret.is_empty()
    {
        return Err(ApiError(AppError::BadRequest(
            "name, issuer_url, client_id, and client_secret are required".into(),
        )));
    }
    if !matches!(
        provider_type.as_str(),
        "oidc" | "keycloak" | "feishu" | "wecom" | "dingtalk"
    ) {
        return Err(ApiError(AppError::BadRequest(
            "provider_type must be one of oidc, keycloak, feishu, wecom, dingtalk".into(),
        )));
    }
    let default_role = match req.default_role.trim().to_ascii_lowercase().as_str() {
        "admin" => "admin",
        "auditor" => "auditor",
        _ => "member",
    };

    let id = new_id_v7();
    let redirect_url = req
        .redirect_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}/api/v1/auth/oidc/callback/{id}",
                state.public_url.trim_end_matches('/')
            )
        });
    let aad = format!("sso_provider:{id}");
    let sealed = state
        .vault
        .seal_bytes(aad.as_bytes(), req.client_secret.as_bytes())
        .await?;

    let row = sqlx::query_as::<_, SsoProviderRow>(
        "INSERT INTO sso_providers \
         (id, name, provider_type, issuer_url, client_id, dek_id, encrypted_client_secret, nonce, \
          redirect_url, default_role, auto_provision, is_enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, TRUE) \
         RETURNING id, name, provider_type, issuer_url, client_id, redirect_url, \
                   default_role, auto_provision, is_enabled, created_at",
    )
    .bind(id)
    .bind(name)
    .bind(&provider_type)
    .bind(issuer_url)
    .bind(client_id)
    .bind(sealed.dek_id)
    .bind(sealed.ciphertext)
    .bind(sealed.nonce)
    .bind(&redirect_url)
    .bind(default_role)
    .bind(req.auto_provision)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "SSO provider '{name}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!(
                "failed to create SSO provider: {e}"
            )))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "sso_provider.create",
            target_type: "sso_provider",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "provider_type": provider_type, "issuer_url": issuer_url }),
        })
        .await;

    Ok(Json(sso_row_to_dto(row)))
}

/// `DELETE /api/v1/sso/providers/{id}`
pub async fn delete_sso_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let res = sqlx::query("DELETE FROM sso_providers WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "delete sso provider failed: {e}"
            )))
        })?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound(
            "SSO provider not found".into(),
        )));
    }
    state.oidc_providers.remove(&id);
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "sso_provider.delete",
            target_type: "sso_provider",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/sso/providers/{id}/sync` — synchronize enterprise directory users (SCIM / LDAP / Feishu / WeCom JSON payload).
pub async fn sync_sso_directory(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
    Json(req): Json<picket_api_types::DirectorySyncRequest>,
) -> ApiResult<Json<picket_api_types::DirectorySyncResponse>> {
    let provider = sqlx::query_as::<_, SsoProviderRow>(
        "SELECT id, name, provider_type, issuer_url, client_id, redirect_url, \
                default_role, auto_provision, is_enabled, created_at \
         FROM sso_providers WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("query sso provider failed: {e}"))))?
    .ok_or_else(|| ApiError(AppError::NotFound("SSO provider not found".into())))?;

    let mut created = 0usize;
    let mut updated = 0usize;
    let mut disabled = 0usize;

    for u in req.users {
        let username = u.username.trim();
        if username.is_empty() {
            continue;
        }
        let role = match u
            .role
            .as_deref()
            .unwrap_or(provider.default_role.as_str())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "admin" => "admin",
            "auditor" => "auditor",
            _ => "member",
        };
        let status = match u
            .status
            .as_deref()
            .unwrap_or("active")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "disabled" | "suspended" | "inactive" => "disabled",
            _ => "active",
        };

        if let Some(existing) = state.repo.find_user_by_username(username).await? {
            sqlx::query(
                "UPDATE users \
                 SET email = COALESCE($1, email), \
                     role = $2, \
                     status = $3, \
                     oidc_subject = COALESCE($4, oidc_subject) \
                 WHERE id = $5",
            )
            .bind(u.email.as_deref())
            .bind(role)
            .bind(status)
            .bind(u.oidc_subject.as_deref())
            .bind(existing.id)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("update synced user failed: {e}"))))?;
            if status == "disabled" {
                disabled += 1;
            } else {
                updated += 1;
            }
        } else {
            sqlx::query(
                "INSERT INTO users (id, username, email, principal_type, oidc_subject, status, role) \
                 VALUES ($1, $2, $3, 'human', $4, $5, $6)",
            )
            .bind(new_id_v7())
            .bind(username)
            .bind(u.email.as_deref())
            .bind(u.oidc_subject.as_deref())
            .bind(status)
            .bind(role)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("insert synced user failed: {e}"))))?;
            created += 1;
        }
    }

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "sso_provider.directory_sync",
            target_type: "sso_provider",
            target_id: Some(&provider.name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "provider_id": id,
                "created": created,
                "updated": updated,
                "disabled": disabled,
            }),
        })
        .await;

    Ok(Json(picket_api_types::DirectorySyncResponse {
        created,
        updated,
        disabled,
    }))
}

fn sso_row_to_dto(r: SsoProviderRow) -> SsoProviderDto {
    SsoProviderDto {
        id: r.id,
        name: r.name,
        provider_type: r.provider_type,
        issuer_url: r.issuer_url,
        client_id: r.client_id,
        redirect_url: r.redirect_url,
        default_role: r.default_role,
        auto_provision: r.auto_provision,
        is_enabled: r.is_enabled,
        created_at: r.created_at,
    }
}
