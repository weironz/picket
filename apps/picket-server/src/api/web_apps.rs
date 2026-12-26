//! Phase 5 Step 34+: Zero-Trust Internal Web Application Reverse Proxy (Teleport App Access parity).
//!
//! Exposes `/api/v1/web-apps` CRUD, top-level `/app/{slug}` + `/app/{slug}/{*path}` reverse proxy,
//! and wildcard subdomain routing (`<slug>.<PICKET_APPS_DOMAIN>/*`):
//! - Enforces Picket login session (`VerifiedUser`) + Cedar `app:access` + live JIT ticket
//! - Decrypts optional Vault-sealed upstream headers (`Authorization`, custom internal tokens)
//! - Supports BOTH direct HTTP/HTTPS/WS/WSS upstream AND private intranet penetration through `picket-agent` reverse tunnels!
//! - Supports full bidirectional WebSocket passthrough (`Upgrade: websocket`) on both path and subdomain routes
//! - Audits every proxied HTTP request and WebSocket connection into `audit_events`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::ws::{
    CloseFrame as AxumCloseFrame, Message as AxumWsMessage, WebSocket, WebSocketUpgrade,
};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Timelike, Utc};
use futures_util::{SinkExt, StreamExt};
use picket_api_types::{CreateWebAppRequest, WebAppDto};
use picket_core::{AppError, new_id_v7};
use picket_db::NewAuditEvent;
use picket_policy::{EvalContext, EvalResource};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{
    HeaderName as TungHeaderName, HeaderValue as TungHeaderValue,
};
use tokio_tungstenite::tungstenite::protocol::CloseFrame as TungCloseFrame;
use tracing::debug;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp, VerifiedUser, to_eval_principal};
use crate::state::AppState;

/// Optional request extension configuring the base domain for wildcard subdomain routing
/// (`<slug>.<apps_domain>`). When absent from request extensions, [`subdomain_app_middleware`]
/// falls back to `PICKET_APPS_DOMAIN`.
#[derive(Debug, Clone)]
pub struct SubdomainAppsDomain(pub Option<String>);

/// Extract a validated `<slug>` from an HTTP `Host` header when it matches `<slug>.<apps_domain>`.
///
/// Strips any optional `:port` suffix, normalizes ASCII case, and rejects multi-level subdomains
/// or slugs containing characters outside `[a-z0-9_-]`.
#[must_use]
pub fn extract_subdomain_slug(host_header: &str, apps_domain: &str) -> Option<String> {
    let domain = apps_domain.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return None;
    }

    let raw_host = host_header.trim();
    if raw_host.is_empty() || raw_host.starts_with('[') {
        return None;
    }

    let host = raw_host
        .split_once(':')
        .map_or(raw_host, |(h, _)| h)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();

    let suffix = format!(".{domain}");
    let slug = host.strip_suffix(&suffix)?;
    if slug.is_empty()
        || slug.contains('.')
        || !slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return None;
    }

    Some(slug.to_owned())
}

/// Axum middleware providing wildcard subdomain routing (`<slug>.<apps_domain>`).
///
/// Resolves `apps_domain` from the [`SubdomainAppsDomain`] request extension if present, otherwise
/// falls back to the `PICKET_APPS_DOMAIN` environment variable. When the incoming `Host` header
/// matches `<slug>.<apps_domain>`, intercepts both HTTP and WebSocket upgrade requests and proxies
/// them directly to the registered web app while preserving the original URI path and query string.
pub async fn subdomain_app_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let apps_domain = if let Some(ext) = req.extensions().get::<SubdomainAppsDomain>() {
        ext.0
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    } else {
        std::env::var("PICKET_APPS_DOMAIN")
            .ok()
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty())
    };

    let host_header = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            req.uri()
                .authority()
                .map(axum::http::uri::Authority::as_str)
        });

    let matched_slug = match (apps_domain.as_deref(), host_header) {
        (Some(domain), Some(host)) => extract_subdomain_slug(host, domain),
        _ => None,
    };

    let Some(slug) = matched_slug else {
        return next.run(req).await;
    };

    let (mut parts, body) = req.into_parts();
    let VerifiedUser(principal) = match VerifiedUser::from_request_parts(&mut parts, &state).await {
        Ok(u) => u,
        Err(err) => return err.into_response(),
    };
    let ClientIp(client_ip) = match ClientIp::from_request_parts(&mut parts, &state).await {
        Ok(ip) => ip,
        Err(err) => return err.into_response(),
    };

    let sub_path = {
        let p = parts.uri.path();
        if p.is_empty() {
            "/".to_owned()
        } else {
            p.to_owned()
        }
    };

    match proxy_web_app_request(
        state,
        principal,
        client_ip,
        slug,
        &sub_path,
        "subdomain",
        parts,
        body,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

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
    let subdomain_url = std::env::var("PICKET_APPS_DOMAIN")
        .ok()
        .map(|d| d.trim().trim_start_matches('.').to_owned())
        .filter(|d| !d.is_empty())
        .map(|domain| format!("https://{}.{domain}", r.slug));
    WebAppDto {
        proxy_path: format!("/app/{}", r.slug),
        subdomain_url,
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

/// `ANY /app/{slug}` — proxy root HTTP or WebSocket request to an internal Web Application.
pub async fn proxy_web_app_root(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(slug): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    let (parts, body) = req.into_parts();
    proxy_web_app_request(state, principal, client_ip, slug, "/", "path", parts, body).await
}

/// `ANY /app/{slug}/{*path}` — proxy sub-path HTTP or WebSocket request to an internal Web Application.
pub async fn proxy_web_app_path(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((slug, rest)): Path<(String, String)>,
    req: Request,
) -> ApiResult<Response> {
    let clean = format!("/{}", rest.trim_start_matches('/'));
    let (parts, body) = req.into_parts();
    proxy_web_app_request(
        state, principal, client_ip, slug, &clean, "path", parts, body,
    )
    .await
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(axum::http::header::UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        })
}

fn upstream_http_to_ws_url(upstream_url: &str, path_with_query: &str) -> Result<String, ApiError> {
    let base = upstream_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if base.starts_with("ws://") || base.starts_with("wss://") {
        base.to_owned()
    } else {
        return Err(ApiError(AppError::Config(format!(
            "unsupported upstream_url scheme for WebSocket: '{upstream_url}'"
        ))));
    };
    Ok(format!("{ws_base}{path_with_query}"))
}

fn build_upstream_ws_request(
    ws_url: &str,
    incoming_headers: &HeaderMap,
    injected_headers: &BTreeMap<String, String>,
    picket_user: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, ApiError> {
    let mut ws_req = ws_url.into_client_request().map_err(|e| {
        ApiError(AppError::Config(format!(
            "invalid upstream WebSocket URL '{ws_url}': {e}"
        )))
    })?;

    let injected_lower: std::collections::HashSet<String> = injected_headers
        .keys()
        .map(|k| k.to_ascii_lowercase())
        .collect();

    let out_headers = ws_req.headers_mut();
    for (k, v) in incoming_headers {
        let lname = k.as_str().to_ascii_lowercase();
        if matches!(
            lname.as_str(),
            "host"
                | "cookie"
                | "connection"
                | "upgrade"
                | "content-length"
                | "transfer-encoding"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
                | "sec-websocket-accept"
                | "x-picket-user"
        ) || injected_lower.contains(&lname)
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            TungHeaderName::from_bytes(k.as_str().as_bytes()),
            TungHeaderValue::from_bytes(v.as_bytes()),
        ) {
            out_headers.append(hn, hv);
        }
    }

    if let Ok(user_val) = TungHeaderValue::from_str(picket_user) {
        out_headers.insert(TungHeaderName::from_static("x-picket-user"), user_val);
    }
    for (hk, hv) in injected_headers {
        if let (Ok(hn), Ok(val)) = (
            TungHeaderName::from_bytes(hk.as_bytes()),
            TungHeaderValue::from_str(hv),
        ) {
            out_headers.insert(hn, val);
        }
    }

    Ok(ws_req)
}

#[allow(clippy::too_many_arguments)]
async fn proxy_web_app_request(
    state: AppState,
    principal: picket_iam::AuthenticatedPrincipal,
    client_ip: String,
    slug: String,
    sub_path: &str,
    routing_mode: &'static str,
    mut parts: Parts,
    body: Body,
) -> ApiResult<Response> {
    let started = Instant::now();
    let is_ws = is_websocket_upgrade(&parts.headers);
    let app = sqlx::query_as::<_, WebAppRow>(
        "SELECT * FROM web_apps WHERE slug = $1 AND is_enabled = TRUE",
    )
    .bind(slug.trim().to_ascii_lowercase())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("lookup web_app failed: {e}"))))?
    .ok_or_else(|| ApiError(AppError::NotFound(format!("web app '{slug}' not found"))))?;

    // 1. Cedar `app:access` + live JIT enforcement (applies to BOTH HTTP and WebSocket BEFORE upgrade)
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
                detail: serde_json::json!({
                    "method": parts.method.as_str(),
                    "path": sub_path,
                    "websocket": is_ws,
                    "routing": routing_mode,
                }),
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

    let path_with_query = match parts.uri.query() {
        Some(q) if !q.is_empty() => format!("{sub_path}?{q}"),
        _ => sub_path.to_owned(),
    };

    // 3a. Full Bidirectional WebSocket Passthrough (`Upgrade: websocket`)
    if is_ws {
        let ws = WebSocketUpgrade::from_request_parts(&mut parts, &state)
            .await
            .map_err(|rej| {
                ApiError(AppError::BadRequest(format!(
                    "invalid WebSocket upgrade request: {rej}"
                )))
            })?;
        return proxy_websocket_upgrade(
            state,
            principal,
            client_ip,
            app,
            path_with_query,
            routing_mode,
            parts.headers,
            injected_headers,
            ws,
        )
        .await;
    }

    // 3b. Standard HTTP/HTTPS reverse proxy
    let body_bytes = axum::body::to_bytes(body, 512 * 1024 * 1024)
        .await
        .map_err(|e| {
            ApiError(AppError::BadRequest(format!(
                "read request body failed: {e}"
            )))
        })?;

    let method = parts.method;
    let headers = parts.headers;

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
            &body_bytes,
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

        let injected_lower: std::collections::HashSet<String> = injected_headers
            .keys()
            .map(|k| k.to_ascii_lowercase())
            .collect();

        for (k, v) in &headers {
            let name = k.as_str().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "host"
                    | "cookie"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "x-picket-user"
            ) || injected_lower.contains(&name)
            {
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
        if !body_bytes.is_empty() {
            req_builder = req_builder.body(body_bytes.to_vec());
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
                "routing": routing_mode,
            }),
        })
        .await;

    Ok((status, resp_headers, resp_body).into_response())
}

#[allow(clippy::too_many_arguments)]
async fn proxy_websocket_upgrade(
    state: AppState,
    principal: picket_iam::AuthenticatedPrincipal,
    client_ip: String,
    app: WebAppRow,
    path_with_query: String,
    routing_mode: &'static str,
    incoming_headers: HeaderMap,
    injected_headers: BTreeMap<String, String>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let ws_url = upstream_http_to_ws_url(&app.upstream_url, &path_with_query)?;
    let ws_req = build_upstream_ws_request(
        &ws_url,
        &incoming_headers,
        &injected_headers,
        &principal.username,
    )?;

    let app_slug = app.slug.clone();
    let app_name = app.name.clone();
    let via_agent = app.agent_id.is_some();

    if let Some(agent_id) = app.agent_id {
        let parsed = reqwest::Url::parse(&app.upstream_url).map_err(|e| {
            ApiError(AppError::Config(format!(
                "invalid upstream_url '{}': {e}",
                app.upstream_url
            )))
        })?;
        let host = parsed
            .host_str()
            .ok_or_else(|| ApiError(AppError::Config("upstream_url missing host".into())))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let is_tls = parsed.scheme().eq_ignore_ascii_case("https");

        let tunnel_stream = state
            .tunnel_registry
            .open_tcp_stream(agent_id, host, port, new_id_v7())
            .await?;

        if is_tls {
            let (upstream_ws, up_resp) = tokio::time::timeout(
                Duration::from_secs(15),
                tokio_tungstenite::client_async_tls_with_config(ws_req, tunnel_stream, None, None),
            )
            .await
            .map_err(|_| {
                ApiError(AppError::Protocol(format!(
                    "timed out establishing TLS WebSocket via agent tunnel to '{app_name}'"
                )))
            })?
            .map_err(|e| {
                ApiError(AppError::Protocol(format!(
                    "upstream TLS WebSocket handshake via agent tunnel failed for '{app_name}': {e}"
                )))
            })?;

            record_ws_connect_audit(
                &state,
                principal.id,
                &app_slug,
                &client_ip,
                &path_with_query,
                via_agent,
                routing_mode,
            )
            .await;

            let ws = apply_selected_subprotocol(ws, &up_resp);
            Ok(ws
                .on_upgrade(move |browser_ws| bridge_ws_streams(browser_ws, upstream_ws, app_slug)))
        } else {
            let (upstream_ws, up_resp) = tokio::time::timeout(
                Duration::from_secs(15),
                tokio_tungstenite::client_async(ws_req, tunnel_stream),
            )
            .await
            .map_err(|_| {
                ApiError(AppError::Protocol(format!(
                    "timed out establishing WebSocket via agent tunnel to '{app_name}'"
                )))
            })?
            .map_err(|e| {
                ApiError(AppError::Protocol(format!(
                    "upstream WebSocket handshake via agent tunnel failed for '{app_name}': {e}"
                )))
            })?;

            record_ws_connect_audit(
                &state,
                principal.id,
                &app_slug,
                &client_ip,
                &path_with_query,
                via_agent,
                routing_mode,
            )
            .await;

            let ws = apply_selected_subprotocol(ws, &up_resp);
            Ok(ws
                .on_upgrade(move |browser_ws| bridge_ws_streams(browser_ws, upstream_ws, app_slug)))
        }
    } else {
        let (upstream_ws, up_resp) = tokio::time::timeout(
            Duration::from_secs(15),
            tokio_tungstenite::connect_async(ws_req),
        )
        .await
        .map_err(|_| {
            ApiError(AppError::Protocol(format!(
                "timed out establishing upstream WebSocket to '{app_name}'"
            )))
        })?
        .map_err(|e| {
            ApiError(AppError::Protocol(format!(
                "upstream WebSocket handshake failed for '{app_name}': {e}"
            )))
        })?;

        record_ws_connect_audit(
            &state,
            principal.id,
            &app_slug,
            &client_ip,
            &path_with_query,
            via_agent,
            routing_mode,
        )
        .await;

        let ws = apply_selected_subprotocol(ws, &up_resp);
        Ok(ws.on_upgrade(move |browser_ws| bridge_ws_streams(browser_ws, upstream_ws, app_slug)))
    }
}

fn apply_selected_subprotocol(
    ws: WebSocketUpgrade,
    up_resp: &tokio_tungstenite::tungstenite::handshake::client::Response,
) -> WebSocketUpgrade {
    if let Some(proto) = up_resp
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ws.protocols([proto.to_owned()])
    } else {
        ws
    }
}

async fn record_ws_connect_audit(
    state: &AppState,
    actor_id: Uuid,
    slug: &str,
    client_ip: &str,
    path_with_query: &str,
    via_agent: bool,
    routing_mode: &'static str,
) {
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(actor_id),
            event_type: "web_app.ws.connect",
            target_type: "web_app",
            target_id: Some(slug),
            client_ip: Some(client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "path": path_with_query,
                "via_agent": via_agent,
                "routing": routing_mode,
            }),
        })
        .await;
}

async fn bridge_ws_streams<S>(
    browser_ws: WebSocket,
    upstream_ws: WebSocketStream<S>,
    app_slug: String,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut browser_tx, mut browser_rx) = browser_ws.split();
    let (mut up_tx, mut up_rx) = upstream_ws.split();

    let mut b2u = tokio::spawn(async move {
        while let Some(msg_res) = browser_rx.next().await {
            let Ok(msg) = msg_res else {
                break;
            };
            match msg {
                AxumWsMessage::Text(txt) => {
                    if up_tx
                        .send(TungMsg::Text(txt.as_str().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                AxumWsMessage::Binary(bin) => {
                    if up_tx.send(TungMsg::Binary(bin)).await.is_err() {
                        break;
                    }
                }
                AxumWsMessage::Ping(payload) => {
                    if up_tx.send(TungMsg::Ping(payload)).await.is_err() {
                        break;
                    }
                }
                AxumWsMessage::Pong(payload) => {
                    if up_tx.send(TungMsg::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                AxumWsMessage::Close(frame) => {
                    let tung_frame = frame.map(|f| TungCloseFrame {
                        code: f.code.into(),
                        reason: f.reason.as_str().into(),
                    });
                    let _ = up_tx.send(TungMsg::Close(tung_frame)).await;
                    let _ = up_tx.flush().await;
                    break;
                }
            }
        }
    });

    let mut u2b = tokio::spawn(async move {
        while let Some(msg_res) = up_rx.next().await {
            let Ok(msg) = msg_res else {
                break;
            };
            match msg {
                TungMsg::Text(txt) => {
                    if browser_tx
                        .send(AxumWsMessage::Text(txt.as_str().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                TungMsg::Binary(bin) => {
                    if browser_tx.send(AxumWsMessage::Binary(bin)).await.is_err() {
                        break;
                    }
                }
                TungMsg::Ping(payload) => {
                    if browser_tx.send(AxumWsMessage::Ping(payload)).await.is_err() {
                        break;
                    }
                }
                TungMsg::Pong(payload) => {
                    if browser_tx.send(AxumWsMessage::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                TungMsg::Close(frame) => {
                    let axum_frame = frame.map(|f| AxumCloseFrame {
                        code: u16::from(f.code),
                        reason: f.reason.as_str().into(),
                    });
                    let _ = browser_tx.send(AxumWsMessage::Close(axum_frame)).await;
                    let _ = browser_tx.flush().await;
                    break;
                }
                TungMsg::Frame(_) => {}
            }
        }
    });

    tokio::select! {
        _ = &mut b2u => {
            let _ = tokio::time::timeout(Duration::from_millis(200), &mut u2b).await;
            u2b.abort();
        }
        _ = &mut u2b => {
            let _ = tokio::time::timeout(Duration::from_millis(200), &mut b2u).await;
            b2u.abort();
        }
    }

    debug!(slug = %app_slug, "web app WebSocket passthrough bridge closed");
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

    let injected_lower: std::collections::HashSet<String> = injected_headers
        .keys()
        .map(|k| k.to_ascii_lowercase())
        .collect();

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
            "host"
                | "cookie"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "x-picket-user"
        ) || injected_lower.contains(&lname)
        {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_subdomain_slug_matches_valid_hosts() {
        assert_eq!(
            extract_subdomain_slug("grafana.apps.picket.test", "apps.picket.test"),
            Some("grafana".into())
        );
        assert_eq!(
            extract_subdomain_slug("Grafana-Prod_01.APPS.PICKET.TEST:8443", ".apps.picket.test"),
            Some("grafana-prod_01".into())
        );
        assert_eq!(
            extract_subdomain_slug("argocd.apps.picket.test.", "apps.picket.test."),
            Some("argocd".into())
        );
    }

    #[test]
    fn extract_subdomain_slug_rejects_invalid_or_non_matching_hosts() {
        assert_eq!(
            extract_subdomain_slug("apps.picket.test", "apps.picket.test"),
            None
        );
        assert_eq!(
            extract_subdomain_slug("a.b.apps.picket.test", "apps.picket.test"),
            None
        );
        assert_eq!(
            extract_subdomain_slug(".apps.picket.test", "apps.picket.test"),
            None
        );
        assert_eq!(
            extract_subdomain_slug("bad!slug.apps.picket.test", "apps.picket.test"),
            None
        );
        assert_eq!(
            extract_subdomain_slug("evilapps.picket.test", "apps.picket.test"),
            None
        );
        assert_eq!(
            extract_subdomain_slug("127.0.0.1:8443", "apps.picket.test"),
            None
        );
        assert_eq!(
            extract_subdomain_slug("[::1]:8443", "apps.picket.test"),
            None
        );
        assert_eq!(extract_subdomain_slug("grafana.apps.picket.test", ""), None);
        assert_eq!(extract_subdomain_slug("", "apps.picket.test"), None);
    }

    #[test]
    fn upstream_http_to_ws_url_converts_schemes() {
        assert_eq!(
            upstream_http_to_ws_url("http://127.0.0.1:3000/", "/ws?room=ops").expect("http -> ws"),
            "ws://127.0.0.1:3000/ws?room=ops"
        );
        assert_eq!(
            upstream_http_to_ws_url("https://internal.local:8443", "/stream")
                .expect("https -> wss"),
            "wss://internal.local:8443/stream"
        );
    }
}
