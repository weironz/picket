use axum::Json;
use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use picket_api_types::{
    ConnectionTestResultDto, CreateLdapProviderRequest, LdapProviderDto, LdapSyncResultDto,
    UserRole,
};
use picket_core::{AppError, new_id_v7};
use picket_db::{NewAuditEvent, UserRow};
use picket_iam::{
    LdapProviderConfig, authenticate_ldap_user, list_ldap_users, test_ldap_connection,
};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp};
use crate::state::AppState;

#[derive(Debug, Clone, sqlx::FromRow)]
struct LdapProviderRow {
    id: Uuid,
    name: String,
    server_url: String,
    use_starttls: bool,
    bind_dn: String,
    bind_password_enc: Option<Vec<u8>>,
    bind_nonce: Option<Vec<u8>>,
    bind_dek_id: Option<Uuid>,
    base_dn: String,
    user_filter: String,
    group_filter: String,
    username_attr: String,
    email_attr: String,
    default_role: String,
    auto_provision: bool,
    custom_ca_pem: Option<String>,
    is_enabled: bool,
    created_at: DateTime<Utc>,
}

fn ldap_bind_aad(provider_id: Uuid) -> Vec<u8> {
    format!("ldap_provider:{provider_id}").into_bytes()
}

fn row_to_dto(row: &LdapProviderRow) -> LdapProviderDto {
    let default_role = match row.default_role.as_str() {
        "admin" => UserRole::Admin,
        "auditor" => UserRole::Auditor,
        _ => UserRole::Member,
    };
    LdapProviderDto {
        id: row.id,
        name: row.name.clone(),
        server_url: row.server_url.clone(),
        use_starttls: row.use_starttls,
        bind_dn: row.bind_dn.clone(),
        has_bind_password: row.bind_password_enc.is_some(),
        base_dn: row.base_dn.clone(),
        user_filter: row.user_filter.clone(),
        group_filter: row.group_filter.clone(),
        username_attr: row.username_attr.clone(),
        email_attr: row.email_attr.clone(),
        default_role,
        auto_provision: row.auto_provision,
        has_custom_ca: row
            .custom_ca_pem
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        is_enabled: row.is_enabled,
        created_at: row.created_at,
    }
}

async fn row_to_config(
    state: &AppState,
    row: &LdapProviderRow,
) -> Result<LdapProviderConfig, AppError> {
    let bind_password = if let (Some(ct), Some(nonce), Some(dek_id)) =
        (&row.bind_password_enc, &row.bind_nonce, row.bind_dek_id)
    {
        let aad = ldap_bind_aad(row.id);
        let bytes = state.vault.open_bytes(dek_id, &aad, ct, nonce).await?;
        String::from_utf8(bytes)
            .map_err(|_| AppError::Crypto("stored LDAP bind password is not UTF-8".into()))?
    } else {
        String::new()
    };
    Ok(LdapProviderConfig {
        name: row.name.clone(),
        server_url: row.server_url.clone(),
        use_starttls: row.use_starttls,
        bind_dn: row.bind_dn.clone(),
        bind_password,
        base_dn: row.base_dn.clone(),
        user_filter: row.user_filter.clone(),
        group_filter: row.group_filter.clone(),
        username_attr: row.username_attr.clone(),
        email_attr: row.email_attr.clone(),
        custom_ca_pem: row.custom_ca_pem.clone(),
    })
}

/// `GET /api/v1/ldap/providers`
pub async fn list_providers(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<LdapProviderDto>>> {
    let rows = sqlx::query_as::<_, LdapProviderRow>(
        "SELECT * FROM ldap_providers ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to list LDAP providers: {e}"
        )))
    })?;
    Ok(Json(rows.iter().map(row_to_dto).collect()))
}

/// `POST /api/v1/ldap/providers`
pub async fn create_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateLdapProviderRequest>,
) -> ApiResult<Json<LdapProviderDto>> {
    let name = req.name.trim();
    let server_url = req.server_url.trim();
    let bind_dn = req.bind_dn.trim();
    let base_dn = req.base_dn.trim();
    if name.is_empty() || server_url.is_empty() || base_dn.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "name, server_url, and base_dn are required".into(),
        )));
    }
    if !server_url.starts_with("ldap://") && !server_url.starts_with("ldaps://") {
        return Err(ApiError(AppError::BadRequest(
            "server_url must start with ldap:// or ldaps://".into(),
        )));
    }
    // Validate custom CA PEM early if supplied.
    if req
        .custom_ca_pem
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        let _ = picket_iam::build_rustls_client_config(req.custom_ca_pem.as_deref())
            .map_err(ApiError)?;
    }

    let id = new_id_v7();
    let (enc, nonce, dek_id) =
        if let Some(pw) = req.bind_password.as_deref().filter(|s| !s.is_empty()) {
            let sealed = state
                .vault
                .seal_bytes(&ldap_bind_aad(id), pw.as_bytes())
                .await
                .map_err(ApiError)?;
            (
                Some(sealed.ciphertext),
                Some(sealed.nonce),
                Some(sealed.dek_id),
            )
        } else {
            (None, None, None)
        };
    let custom_ca_pem = req
        .custom_ca_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let row = sqlx::query_as::<_, LdapProviderRow>(
        "INSERT INTO ldap_providers \
         (id, name, server_url, use_starttls, bind_dn, bind_password_enc, bind_nonce, bind_dek_id, \
          base_dn, user_filter, group_filter, username_attr, email_attr, default_role, auto_provision, \
          custom_ca_pem, is_enabled) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) \
         RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(server_url)
    .bind(req.use_starttls)
    .bind(bind_dn)
    .bind(enc)
    .bind(nonce)
    .bind(dek_id)
    .bind(base_dn)
    .bind(req.user_filter.trim())
    .bind(req.group_filter.trim())
    .bind(req.username_attr.trim())
    .bind(req.email_attr.trim())
    .bind(req.default_role.as_str())
    .bind(req.auto_provision)
    .bind(custom_ca_pem)
    .bind(req.is_enabled)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Conflict(format!("failed to create LDAP provider: {e}"))))?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "ldap.provider_create",
            target_type: "ldap_provider",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "server_url": server_url, "base_dn": base_dn }),
        })
        .await;

    Ok(Json(row_to_dto(&row)))
}

/// `DELETE /api/v1/ldap/providers/{id}`
pub async fn delete_provider(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    sqlx::query("DELETE FROM ldap_providers WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "failed to delete LDAP provider: {e}"
            )))
        })?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// `POST /api/v1/ldap/providers/{id}/test`
pub async fn test_provider(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ConnectionTestResultDto>> {
    let row = sqlx::query_as::<_, LdapProviderRow>("SELECT * FROM ldap_providers WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("DB error: {e}"))))?
        .ok_or_else(|| ApiError(AppError::NotFound("LDAP provider not found".into())))?;
    let cfg = row_to_config(&state, &row).await.map_err(ApiError)?;
    match test_ldap_connection(&cfg).await {
        Ok(msg) => Ok(Json(ConnectionTestResultDto {
            ok: true,
            message: msg,
        })),
        Err(err) => Ok(Json(ConnectionTestResultDto {
            ok: false,
            message: err.to_string(),
        })),
    }
}

/// `POST /api/v1/ldap/providers/{id}/sync`
pub async fn sync_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<LdapSyncResultDto>> {
    let row = sqlx::query_as::<_, LdapProviderRow>("SELECT * FROM ldap_providers WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("DB error: {e}"))))?
        .ok_or_else(|| ApiError(AppError::NotFound("LDAP provider not found".into())))?;
    let cfg = row_to_config(&state, &row).await.map_err(ApiError)?;
    let entries = list_ldap_users(&cfg).await.map_err(ApiError)?;

    let mut created = 0usize;
    let mut updated = 0usize;
    for entry in &entries {
        if let Some(existing) = state
            .repo
            .find_user_by_username(&entry.username)
            .await
            .map_err(ApiError)?
        {
            if entry.email.is_some() && entry.email != existing.email {
                let _ =
                    sqlx::query("UPDATE users SET email = $1, updated_at = NOW() WHERE id = $2")
                        .bind(entry.email.as_deref())
                        .bind(existing.id)
                        .execute(&state.pool)
                        .await;
                updated += 1;
            }
        } else {
            let uid = new_id_v7();
            sqlx::query(
                "INSERT INTO users (id, username, email, principal_type, role, status) \
                 VALUES ($1, $2, $3, 'human', $4, 'active')",
            )
            .bind(uid)
            .bind(&entry.username)
            .bind(entry.email.as_deref())
            .bind(&row.default_role)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError(AppError::Storage(format!("failed to sync LDAP user: {e}"))))?;
            created += 1;
        }
    }

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "ldap.directory_sync",
            target_type: "ldap_provider",
            target_id: Some(&row.name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "discovered": entries.len(),
                "created": created,
                "updated": updated,
            }),
        })
        .await;

    Ok(Json(LdapSyncResultDto {
        provider_id: id,
        discovered: entries.len(),
        created,
        updated,
    }))
}

/// Attempt authenticating `username`/`password` against all enabled native LDAP/AD providers.
/// Auto-provisions the local `users` record when `auto_provision = true`.
pub async fn try_ldap_login_fallback(
    state: &AppState,
    username: &str,
    password: &str,
) -> Option<UserRow> {
    let rows = sqlx::query_as::<_, LdapProviderRow>(
        "SELECT * FROM ldap_providers WHERE is_enabled = TRUE ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    .ok()?;

    for row in rows {
        let Ok(cfg) = row_to_config(state, &row).await else {
            continue;
        };
        if let Ok(entry) = authenticate_ldap_user(&cfg, username, password).await {
            if let Ok(Some(existing)) = state.repo.find_user_by_username(&entry.username).await {
                return Some(existing);
            }
            if row.auto_provision {
                let uid = new_id_v7();
                let inserted = sqlx::query_as::<_, UserRow>(
                    "INSERT INTO users (id, username, email, principal_type, role, status) \
                     VALUES ($1, $2, $3, 'human', $4, 'active') \
                     ON CONFLICT (username) DO UPDATE SET updated_at = NOW() \
                     RETURNING *",
                )
                .bind(uid)
                .bind(&entry.username)
                .bind(entry.email.as_deref())
                .bind(&row.default_role)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten();
                if inserted.is_some() {
                    return inserted;
                }
            }
        }
    }
    None
}
