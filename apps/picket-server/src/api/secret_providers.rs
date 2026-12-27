use axum::Json;
use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use picket_api_types::{
    ConnectionTestResultDto, CreateExternalSecretProviderRequest, ExternalSecretProviderDto,
    ExternalSecretProviderType, FetchExternalSecretRequest, FetchExternalSecretResponse,
};
use picket_core::{AppError, PlainSecret, new_id_v7};
use picket_db::NewAuditEvent;
use picket_vault::{
    ExternalProviderConfig, build_http_client_with_custom_ca, fetch_external_secret,
    mask_secret_preview, parse_ext_reference, test_external_provider,
};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp};
use crate::state::AppState;

#[derive(Debug, Clone, sqlx::FromRow)]
struct ExternalSecretProviderRow {
    id: Uuid,
    name: String,
    slug: String,
    provider_type: String,
    base_url: String,
    mount_or_workspace: String,
    environment: String,
    secret_path: String,
    namespace: Option<String>,
    token_enc: Option<Vec<u8>>,
    token_nonce: Option<Vec<u8>>,
    token_dek_id: Option<Uuid>,
    custom_ca_pem: Option<String>,
    is_enabled: bool,
    created_at: DateTime<Utc>,
}

fn token_aad(provider_id: Uuid) -> Vec<u8> {
    format!("external_secret_provider:{provider_id}").into_bytes()
}

fn row_to_dto(row: &ExternalSecretProviderRow) -> ExternalSecretProviderDto {
    ExternalSecretProviderDto {
        id: row.id,
        name: row.name.clone(),
        slug: row.slug.clone(),
        provider_type: ExternalSecretProviderType::parse(&row.provider_type),
        base_url: row.base_url.clone(),
        mount_or_workspace: row.mount_or_workspace.clone(),
        environment: row.environment.clone(),
        secret_path: row.secret_path.clone(),
        namespace: row.namespace.clone(),
        has_token: row.token_enc.is_some(),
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
    row: &ExternalSecretProviderRow,
) -> Result<ExternalProviderConfig, AppError> {
    let token = if let (Some(ct), Some(nonce), Some(dek_id)) =
        (&row.token_enc, &row.token_nonce, row.token_dek_id)
    {
        let bytes = state
            .vault
            .open_bytes(dek_id, &token_aad(row.id), ct, nonce)
            .await?;
        String::from_utf8(bytes)
            .map_err(|_| AppError::Crypto("stored external provider token is not UTF-8".into()))?
    } else {
        String::new()
    };
    Ok(ExternalProviderConfig {
        slug: row.slug.clone(),
        provider_type: ExternalSecretProviderType::parse(&row.provider_type),
        base_url: row.base_url.clone(),
        mount_or_workspace: row.mount_or_workspace.clone(),
        environment: row.environment.clone(),
        secret_path: row.secret_path.clone(),
        namespace: row.namespace.clone(),
        token,
        custom_ca_pem: row.custom_ca_pem.clone(),
    })
}

/// `GET /api/v1/secret-providers`
pub async fn list_providers(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<ExternalSecretProviderDto>>> {
    let rows = sqlx::query_as::<_, ExternalSecretProviderRow>(
        "SELECT * FROM external_secret_providers ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "failed to list external secret providers: {e}"
        )))
    })?;
    Ok(Json(rows.iter().map(row_to_dto).collect()))
}

/// `POST /api/v1/secret-providers`
pub async fn create_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateExternalSecretProviderRequest>,
) -> ApiResult<Json<ExternalSecretProviderDto>> {
    let name = req.name.trim();
    let slug = req.slug.trim().to_ascii_lowercase();
    let base_url = req.base_url.trim();
    if name.is_empty() || slug.is_empty() || base_url.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "name, slug, and base_url are required".into(),
        )));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError(AppError::BadRequest(
            "slug may only contain ASCII letters, digits, '-' and '_'".into(),
        )));
    }
    if req
        .custom_ca_pem
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        let _ = build_http_client_with_custom_ca(
            req.custom_ca_pem.as_deref(),
            std::time::Duration::from_secs(5),
        )
        .map_err(ApiError)?;
    }

    let id = new_id_v7();
    let (enc, nonce, dek_id) = if let Some(tok) = req.token.as_deref().filter(|s| !s.is_empty()) {
        let sealed = state
            .vault
            .seal_bytes(&token_aad(id), tok.as_bytes())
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

    let row = sqlx::query_as::<_, ExternalSecretProviderRow>(
        "INSERT INTO external_secret_providers \
         (id, name, slug, provider_type, base_url, mount_or_workspace, environment, secret_path, \
          namespace, token_enc, token_nonce, token_dek_id, custom_ca_pem, is_enabled) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) \
         RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(&slug)
    .bind(req.provider_type.as_str())
    .bind(base_url)
    .bind(req.mount_or_workspace.trim())
    .bind(req.environment.trim())
    .bind(req.secret_path.trim())
    .bind(
        req.namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    )
    .bind(enc)
    .bind(nonce)
    .bind(dek_id)
    .bind(custom_ca_pem)
    .bind(req.is_enabled)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AppError::Conflict(format!(
            "failed to create external secret provider: {e}"
        )))
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "secret_provider.create",
            target_type: "secret_provider",
            target_id: Some(&slug),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "provider_type": req.provider_type.as_str(),
                "base_url": base_url,
            }),
        })
        .await;

    Ok(Json(row_to_dto(&row)))
}

/// `DELETE /api/v1/secret-providers/{id}`
pub async fn delete_provider(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    sqlx::query("DELETE FROM external_secret_providers WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            ApiError(AppError::Storage(format!(
                "failed to delete external secret provider: {e}"
            )))
        })?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// `POST /api/v1/secret-providers/{id}/test`
pub async fn test_provider(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ConnectionTestResultDto>> {
    let row = sqlx::query_as::<_, ExternalSecretProviderRow>(
        "SELECT * FROM external_secret_providers WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("DB error: {e}"))))?
    .ok_or_else(|| {
        ApiError(AppError::NotFound(
            "external secret provider not found".into(),
        ))
    })?;
    let cfg = row_to_config(&state, &row).await.map_err(ApiError)?;
    match test_external_provider(&cfg).await {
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

/// `POST /api/v1/secret-providers/{id}/fetch` — verifies a secret key can be retrieved and returns a masked preview.
pub async fn fetch_secret_preview(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<Uuid>,
    Json(req): Json<FetchExternalSecretRequest>,
) -> ApiResult<Json<FetchExternalSecretResponse>> {
    let key = req.key.trim();
    if key.is_empty() {
        return Err(ApiError(AppError::BadRequest("key is required".into())));
    }
    let row = sqlx::query_as::<_, ExternalSecretProviderRow>(
        "SELECT * FROM external_secret_providers WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("DB error: {e}"))))?
    .ok_or_else(|| {
        ApiError(AppError::NotFound(
            "external secret provider not found".into(),
        ))
    })?;
    let cfg = row_to_config(&state, &row).await.map_err(ApiError)?;
    let secret = fetch_external_secret(&cfg, key, req.path_override.as_deref())
        .await
        .map_err(ApiError)?;
    let text = secret.expose_str();
    Ok(Json(FetchExternalSecretResponse {
        provider_slug: row.slug,
        key: key.to_string(),
        resolved: true,
        length: text.chars().count(),
        preview: mask_secret_preview(text),
    }))
}

/// Resolve an `ext://<slug>/<key>` or `ext://<slug>/<path>#<key>` reference transparently via DB-configured providers.
pub async fn resolve_ext_secret_if_ref(
    state: &AppState,
    raw: &str,
) -> Result<Option<PlainSecret>, AppError> {
    let Some((slug, path_override, key)) = parse_ext_reference(raw) else {
        return Ok(None);
    };
    let row = sqlx::query_as::<_, ExternalSecretProviderRow>(
        "SELECT * FROM external_secret_providers WHERE slug = $1 AND is_enabled = TRUE",
    )
    .bind(&slug)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| AppError::Storage(format!("DB error resolving ext:// secret: {e}")))?
    .ok_or_else(|| {
        AppError::NotFound(format!(
            "enabled external secret provider '{slug}' not found"
        ))
    })?;
    let cfg = row_to_config(state, &row).await?;
    let secret = fetch_external_secret(&cfg, &key, path_override.as_deref()).await?;
    Ok(Some(secret))
}
