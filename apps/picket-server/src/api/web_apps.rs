//! Phase 5 Step 34: Zero-Trust Internal Web Application Reverse Proxy (Teleport App Access parity).
//!
//! Exposes `/api/v1/web-apps` CRUD and top-level `/app/{slug}` + `/app/{slug}/{*path}` reverse proxy:
//! - Enforces Picket login session (`VerifiedUser`) + Cedar `app:access` + live JIT ticket
//! - Decrypts optional Vault-sealed upstream headers (`Authorization`, custom internal tokens)
//! - Supports BOTH direct HTTP/HTTPS upstream AND private intranet penetration through `picket-agent` reverse tunnels!
//! - Audits every proxied HTTP request into `audit_events`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Timelike, Utc};
use picket_api_types::{CreateWebAppRequest, WebAppDto};
use picket_core::{AppError, new_id_v7};
use picket_db::NewAuditEvent;
use picket_policy::{EvalContext, EvalResource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser, to_eval_principal};
use crate::state::AppState;

#[derive(Debug, sqlx::FromRow)]
struct WebAppRow {
    id: Uuid,
    name: String,
    slug: String,
    upstream_url: String,
    agent_id: Option<Uuid>,
    env: String,
    description: String,
    dek_id: Option<Uuid>,
    encrypted_headers: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
    is_enabled: bool,
    created_at: DateTime<Utc>,
}

fn web_app_row_to_dto(r: WebAppRow) -> WebAppDto {
    WebAppDto {
        proxy_path: format!("/app/{}", r.slug),
        id: r.id,
        name: r.name,
        slug: r.slug,
        upstream_url: r.upstream_url,
        agent_id: r.agent_id,
        env: r.env,
        description: r.description,
        is_enabled: r.is_enabled,
        created_at: r.created_at,
    }
}

/// `GET /api/v1/web-apps`
pub async fn list_web_apps(
    State(state): State<AppState>,
    VerifiedUser(_user): VerifiedUser,
) -> ApiResult<Json<Vec<WebAppDto>>> {
    let rows = sqlx::query_as::<_, WebAppRow>(
        "SELECT * FROM web_apps WHERE is_enabled = TRUE ORDER BY env ASC, name ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("list web_apps failed: {e}"))))?;

    Ok(Json(rows.into_iter().map(web_app_row_to_dto).collect()))
}

/// `POST /api/v1/web-apps`
pub async fn create_web_app(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateWebAppRequest>,
) -> ApiResult<Json<WebAppDto>> {
    let name = req.name.trim();
    let slug = req.slug.trim().to_ascii_lowercase();
    let upstream_url = req.upstream_url.trim().trim_end_matches('/');

    if name.is_empty() || slug.is_empty() || upstream_url.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "name, slug, and upstream_url are required".into(),
        )));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(ApiError(AppError::BadRequest(
            "slug may only contain lowercase letters, digits, '-' or '_'".into(),
        )));
    }
    if !upstream_url.starts_with("http://") && !upstream_url.starts_with("https://") {
        return Err(ApiError(AppError::BadRequest(
            "upstream_url must start with http:// or https://".into(),
        )));
    }
    let env = match req.env.trim().to_ascii_lowercase().as_str() {
        "prod" => "prod",
        "staging" => "staging",
        _ => "dev",
    };

    let id = new_id_v7();
    let (dek_id, enc_headers, nonce) = if req.inject_headers.is_empty() {
        (None, None, None)
    } else {
        let json_bytes = serde_json::to_vec(&req.inject_headers)
            .map_err(|e| ApiError(AppError::Internal(format!("serialize headers failed: {e}"))))?;
        let aad = format!("web_app_headers:{id}");
        let sealed = state.vault.seal_bytes(aad.as_bytes(), &json_bytes).await?;
        (
            Some(sealed.dek_id),
            Some(sealed.ciphertext),
            Some(sealed.nonce),
        )
    };

    let row = sqlx::query_as::<_, WebAppRow>(
        "INSERT INTO web_apps \
         (id, name, slug, upstream_url, agent_id, env, description, dek_id, encrypted_headers, nonce, is_enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, TRUE) \
         RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(&slug)
    .bind(upstream_url)
    .bind(req.agent_id)
    .bind(env)
    .bind(req.description.trim())
    .bind(dek_id)
    .bind(enc_headers)
    .bind(nonce)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "web app '{name}' or slug '{slug}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!("create web app failed: {e}")))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "web_app.create",
            target_type: "web_app",
            target_id: Some(&slug),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "upstream_url": upstream_url,
                "agent_id": req.agent_id,
                "env": env,
            }),
        })
        .await;

    Ok(Json(web_app_row_to_dto(row)))
}

/// `DELETE /api/v1/web-apps/{id}`
pub async fn delete_web_app(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let res = sqlx::query("DELETE FROM web_apps WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("delete web app failed: {e}"))))?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound("web app not found".into())));
    }
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "web_app.delete",
            target_type: "web_app",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `ANY /app/{slug}` — proxy root request to an internal Web Application.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_web_app_root(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(slug): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    proxy_web_app_inner(
        state, principal, client_ip, slug, "/", method, uri, headers, body,
    )
    .await
}

/// `ANY /app/{slug}/{*path}` — proxy sub-path request to an internal Web Application.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_web_app_path(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((slug, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let clean = format!("/{}", rest.trim_start_matches('/'));
    proxy_web_app_inner(
        state, principal, client_ip, slug, &clean, method, uri, headers, body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_web_app_inner(
    state: AppState,
    principal: picket_iam::AuthenticatedPrincipal,
    client_ip: String,
    slug: String,
    sub_path: &str,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let started = Instant::now();
    let app = sqlx::query_as::<_, WebAppRow>(
        "SELECT * FROM web_apps WHERE slug = $1 AND is_enabled = TRUE",
    )
    .bind(slug.trim().to_ascii_lowercase())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("lookup web_app failed: {e}"))))?
    .ok_or_else(|| ApiError(AppError::NotFound(format!("web app '{slug}' not found"))))?;

    // 1. Cedar `app:access` + live JIT enforcement
    let has_approved_ticket = state
        .repo
        .has_active_jit_ticket(principal.id, app.id, &app.slug, "app:access")
        .await?;
    let decision = state
        .policy_evaluator
        .authorize(
            &to_eval_principal(&principal),
            "app:access",
            &EvalResource {
                asset_id: app.id,
                asset_name: app.name.clone(),
                env: app.env.clone(),
                protocol: "http".into(),
                os_account: app.slug.clone(),
                tags: BTreeMap::new(),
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
                event_type: "web_app.proxy.deny",
                target_type: "web_app",
                target_id: Some(&app.slug),
                client_ip: Some(&client_ip),
                decision: "deny",
                detail: serde_json::json!({ "method": method.as_str(), "path": sub_path }),
            })
            .await;
        return Err(ApiError(AppError::Forbidden(format!(
            "Cedar policy denied app:access for '{}'",
            app.name
        ))));
    }

    // 2. Decrypt optional Vault-sealed injected headers
    let mut injected_headers: BTreeMap<String, String> = BTreeMap::new();
    if let (Some(dek_id), Some(ct), Some(nonce)) = (
        app.dek_id,
        app.encrypted_headers.as_deref(),
        app.nonce.as_deref(),
    ) {
        let aad = format!("web_app_headers:{}", app.id);
        let raw = state
            .vault
            .open_bytes(dek_id, aad.as_bytes(), ct, nonce)
            .await?;
        injected_headers = serde_json::from_slice(&raw).unwrap_or_default();
    }

    let path_with_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("{sub_path}?{q}"),
        _ => sub_path.to_owned(),
    };

    // 3. Forward upstream (via `picket-agent` reverse tunnel if `agent_id` set, otherwise direct HTTP/HTTPS)
    let (status, resp_headers, resp_body) = if let Some(agent_id) = app.agent_id {
        proxy_http_via_agent_tunnel(
            &state,
            agent_id,
            &app.upstream_url,
            &method,
            &path_with_query,
            &headers,
            &injected_headers,
            &principal.username,
            &body,
        )
        .await?
    } else {
        let target_url = format!("{}{}", app.upstream_url, path_with_query);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ApiError(AppError::Internal(format!("build proxy http client: {e}"))))?;

        let req_method =
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
        let mut req_builder = client.request(req_method, &target_url);

        for (k, v) in &headers {
            let name = k.as_str().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "host" | "cookie" | "connection" | "content-length" | "transfer-encoding"
            ) {
                continue;
            }
            if let Ok(val_str) = v.to_str() {
                req_builder = req_builder.header(k.as_str(), val_str);
            }
        }
        req_builder = req_builder.header("X-Picket-User", &principal.username);
        for (hk, hv) in &injected_headers {
            req_builder = req_builder.header(hk.as_str(), hv.as_str());
        }
        if !body.is_empty() {
            req_builder = req_builder.body(body.to_vec());
        }

        let up_resp = req_builder.send().await.map_err(|e| {
            ApiError(AppError::Protocol(format!(
                "upstream web app '{}' unreachable: {e}",
                app.name
            )))
        })?;
        let st = StatusCode::from_u16(up_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let mut out_headers = HeaderMap::new();
        for (k, v) in up_resp.headers() {
            let lname = k.as_str().to_ascii_lowercase();
            if matches!(
                lname.as_str(),
                "transfer-encoding" | "connection" | "content-length"
            ) {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_str().as_bytes()),
                HeaderValue::from_bytes(v.as_bytes()),
            ) {
                out_headers.insert(hn, hv);
            }
        }
        let resp_bytes = up_resp.bytes().await.map_err(|e| {
            ApiError(AppError::Protocol(format!(
                "failed reading upstream web app body: {e}"
            )))
        })?;
        (st, out_headers, resp_bytes)
    };

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "web_app.proxy.access",
            target_type: "web_app",
            target_id: Some(&app.slug),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "method": method.as_str(),
                "path": path_with_query,
                "status": status.as_u16(),
                "elapsed_ms": elapsed_ms,
                "via_agent": app.agent_id.is_some(),
            }),
        })
        .await;

    Ok((status, resp_headers, resp_body).into_response())
}

#[allow(clippy::too_many_arguments)]
async fn proxy_http_via_agent_tunnel(
    state: &AppState,
    agent_id: Uuid,
    upstream_url: &str,
    method: &Method,
    path_with_query: &str,
    headers: &HeaderMap,
    injected_headers: &BTreeMap<String, String>,
    picket_user: &str,
    body: &Bytes,
) -> Result<(StatusCode, HeaderMap, Bytes), ApiError> {
    let parsed = reqwest::Url::parse(upstream_url).map_err(|e| {
        ApiError(AppError::Config(format!(
            "invalid upstream_url '{upstream_url}': {e}"
        )))
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ApiError(AppError::Config("upstream_url missing host".into())))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let mut stream = state
        .tunnel_registry
        .open_tcp_stream(agent_id, host, port, new_id_v7())
        .await?;

    let mut req_raw = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nX-Picket-User: {}\r\n",
        method.as_str(),
        path_with_query,
        host,
        port,
        picket_user
    );
    for (k, v) in headers {
        let lname = k.as_str().to_ascii_lowercase();
        if matches!(
            lname.as_str(),
            "host" | "cookie" | "connection" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            req_raw.push_str(&format!("{}: {}\r\n", k.as_str(), vs));
        }
    }
    for (hk, hv) in injected_headers {
        req_raw.push_str(&format!("{hk}: {hv}\r\n"));
    }
    if !body.is_empty() {
        req_raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_raw.push_str("\r\n");

    stream
        .write_all(req_raw.as_bytes())
        .await
        .map_err(|e| ApiError(AppError::Protocol(format!("tunnel HTTP write failed: {e}"))))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| ApiError(AppError::Protocol(format!("tunnel body write failed: {e}"))))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| ApiError(AppError::Protocol(format!("tunnel flush failed: {e}"))))?;

    let mut resp_buf = Vec::new();
    stream
        .read_to_end(&mut resp_buf)
        .await
        .map_err(|e| ApiError(AppError::Protocol(format!("tunnel HTTP read failed: {e}"))))?;

    let split_pos = resp_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            ApiError(AppError::Protocol(
                "malformed HTTP response via tunnel".into(),
            ))
        })?;
    let head_str = String::from_utf8_lossy(&resp_buf[..split_pos]);
    let body_bytes = Bytes::copy_from_slice(&resp_buf[split_pos + 4..]);

    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY);

    let mut out_headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lname = k.trim().to_ascii_lowercase();
            if matches!(
                lname.as_str(),
                "transfer-encoding" | "connection" | "content-length"
            ) {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_str(v.trim()),
            ) {
                out_headers.insert(hn, hv);
            }
        }
    }

    Ok((status_code, out_headers, body_bytes))
}
