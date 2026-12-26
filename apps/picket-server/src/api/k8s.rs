use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::{Timelike, Utc};
use futures_util::{SinkExt, StreamExt};
use picket_api_types::{K8sPodSummaryDto, TerminalWsFrame};
use picket_core::{AppError, new_id_v7};
use picket_db::SessionRow;
use picket_iam::extract_session_token;
use picket_policy::{EvalContext, EvalResource};
use serde::Deserialize;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tracing::{debug, info};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, VerifiedUser, to_eval_principal};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct K8sPodsQuery {
    pub namespace: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct K8sExecQuery {
    pub namespace: Option<String>,
    pub pod: String,
    pub container: Option<String>,
    pub cmd: Option<String>,
}

/// `GET /api/v1/k8s/{asset_id}/kubeconfig` — download a ready-to-use Zero-Trust `kubeconfig` YAML.
pub async fn get_kubeconfig(
    State(state): State<AppState>,
    VerifiedUser(_user): VerifiedUser,
    headers: HeaderMap,
    Path(asset_id): Path<Uuid>,
) -> ApiResult<Response> {
    let token = extract_session_token(&headers).ok_or_else(|| {
        ApiError(AppError::Unauthorized(
            "missing session token for kubeconfig".into(),
        ))
    })?;
    let yaml = state
        .k8s_proxy
        .generate_kubeconfig(&state.public_url, asset_id, &token)
        .await?;

    Ok((
        [
            (header::CONTENT_TYPE, "application/yaml; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"picket-kubeconfig.yaml\"",
            ),
        ],
        yaml,
    )
        .into_response())
}

/// `GET /api/v1/k8s/{asset_id}/pods` — list Kubernetes pods in a namespace via `K8sProxyService`.
pub async fn list_k8s_pods(
    State(state): State<AppState>,
    VerifiedUser(user): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(asset_id): Path<Uuid>,
    Query(q): Query<K8sPodsQuery>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<K8sPodSummaryDto>>> {
    let ns = q
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let api_path = format!("/api/v1/namespaces/{ns}/pods");
    let resp = state
        .k8s_proxy
        .proxy_request(
            &user,
            asset_id,
            &Method::GET,
            &api_path,
            None,
            &headers,
            Bytes::new(),
            &client_ip,
        )
        .await?;

    let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
    let mut pods = Vec::new();
    if let Some(items) = json.get("items").and_then(serde_json::Value::as_array) {
        for item in items {
            let name = item
                .pointer("/metadata/name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if name.is_empty() {
                continue;
            }
            let namespace = item
                .pointer("/metadata/namespace")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(ns)
                .to_owned();
            let phase = item
                .pointer("/status/phase")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Running")
                .to_owned();
            let containers = item
                .pointer("/spec/containers")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.get("name").and_then(serde_json::Value::as_str))
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            pods.push(K8sPodSummaryDto {
                name,
                namespace,
                phase,
                containers,
            });
        }
    }
    Ok(Json(pods))
}

/// `GET /api/v1/ws/k8s/{asset_id}/exec` — Zero-Trust WebSocket bridge to Kubernetes Pod exec (`v4.channel.k8s.io`).
pub async fn ws_k8s_exec(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(asset_id): Path<Uuid>,
    Query(q): Query<K8sExecQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    let pod = q.pod.trim().to_owned();
    if pod.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "pod query parameter is required".into(),
        )));
    }
    let namespace = q
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_owned();
    let cmd = q
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/bin/sh")
        .to_owned();

    let asset = state
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .filter(|a| a.protocol == "k8s")
        .ok_or_else(|| {
            ApiError(AppError::NotFound(
                "Kubernetes cluster asset not found".into(),
            ))
        })?;

    let accounts = state.repo.list_asset_accounts_for_asset(asset.id).await?;
    let account = accounts.into_iter().next().ok_or_else(|| {
        ApiError(AppError::Config(format!(
            "Kubernetes asset '{}' has no configured ServiceAccount credential",
            asset.name
        )))
    })?;

    // Enforce Cedar `k8s:write` + live JIT ticket + AssetGroup
    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let has_approved_ticket = state
        .repo
        .has_active_jit_ticket(principal.id, asset.id, &account.os_username, "k8s:write")
        .await?;

    let decision = state
        .policy_evaluator
        .authorize(
            &to_eval_principal(&principal),
            "k8s:write",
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
        return Err(ApiError(AppError::Forbidden(format!(
            "Cedar policy denied k8s:write exec on cluster '{}'",
            asset.name
        ))));
    }

    let sa_token = match (
        account.dek_id,
        account.ciphertext.as_deref(),
        account.nonce.as_deref(),
    ) {
        (Some(dek_id), Some(ct), Some(nonce)) => {
            let plain = state
                .vault
                .open_account_secret(account.id, dek_id, ct, nonce)
                .await?;
            Some(plain.expose_str().trim().to_owned())
        }
        _ => None,
    };

    let ws_base = build_k8s_ws_base(&asset.host, asset.port);
    let mut upstream_url = format!(
        "{ws_base}/api/v1/namespaces/{namespace}/pods/{pod}/exec?stdin=true&stdout=true&stderr=true&tty=true&command={cmd}"
    );
    if let Some(ref c) = q
        .container
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        upstream_url.push_str(&format!("&container={c}"));
    }

    let session_id = new_id_v7();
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
            protocol: "k8s".into(),
            client_source: "web".into(),
            client_ip,
            gateway_node_id: state.node_id.clone(),
            status: "active".into(),
            ai_risk_summary: None,
            started_at: Utc::now(),
            ended_at: None,
            close_reason: None,
        })
        .await?;

    state
        .command_writer
        .record(
            session_id,
            0,
            "k8s_api",
            format!("EXEC {namespace}/{pod} -- {cmd}"),
            "allow",
        )
        .await;

    let repo = state.repo.clone();
    let cluster_name = asset.name.clone();

    Ok(ws.on_upgrade(move |browser_ws| async move {
        bridge_k8s_exec_ws(
            browser_ws,
            upstream_url,
            sa_token,
            session_id,
            cluster_name,
            repo,
        )
        .await;
    }))
}

async fn bridge_k8s_exec_ws(
    browser_ws: WebSocket,
    upstream_url: String,
    sa_token: Option<String>,
    session_id: Uuid,
    cluster_name: String,
    repo: picket_db::PicketRepo,
) {
    let mut req = match upstream_url.into_client_request() {
        Ok(r) => r,
        Err(err) => {
            debug!(%session_id, error = %err, "invalid K8s exec WS URL");
            let _ = repo.close_session(session_id, "closed", "bad_ws_url").await;
            return;
        }
    };
    if let Ok(proto) = HeaderValue::from_str("v4.channel.k8s.io") {
        req.headers_mut().insert("sec-websocket-protocol", proto);
    }
    if let Some(ref token) = sa_token
        && let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}"))
    {
        req.headers_mut().insert("authorization", val);
    }

    let (upstream_ws, _) = match tokio_tungstenite::connect_async(req).await {
        Ok(pair) => pair,
        Err(err) => {
            debug!(%session_id, %cluster_name, error = %err, "upstream K8s exec WS connect failed");
            let _ = repo
                .close_session(session_id, "closed", "upstream_ws_failed")
                .await;
            return;
        }
    };

    info!(%session_id, %cluster_name, "K8s Pod WebSocket exec bridge established");

    let (mut browser_tx, mut browser_rx) = browser_ws.split();
    let (mut up_tx, mut up_rx) = upstream_ws.split();

    let b2u = tokio::spawn(async move {
        while let Some(Ok(msg)) = browser_rx.next().await {
            let input_bytes = match msg {
                AxumWsMessage::Binary(bin) => match TerminalWsFrame::decode(&bin) {
                    Ok(TerminalWsFrame::Data(data)) => data,
                    Ok(_) => continue,
                    Err(_) => bin.to_vec(),
                },
                AxumWsMessage::Text(txt) => txt.as_bytes().to_vec(),
                AxumWsMessage::Close(_) => break,
                _ => continue,
            };
            // Kubernetes exec channel 0 = stdin
            let mut framed = Vec::with_capacity(1 + input_bytes.len());
            framed.push(0x00);
            framed.extend_from_slice(&input_bytes);
            if up_tx.send(TungMsg::Binary(framed.into())).await.is_err() {
                break;
            }
        }
    });

    let u2b = tokio::spawn(async move {
        while let Some(Ok(msg)) = up_rx.next().await {
            match msg {
                TungMsg::Binary(bin) if bin.len() > 1 => {
                    let channel = bin[0];
                    if (channel == 1 || channel == 2)
                        && let Ok(out) = TerminalWsFrame::Data(bin[1..].to_vec()).encode()
                        && browser_tx
                            .send(AxumWsMessage::Binary(out.into()))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                TungMsg::Text(txt) => {
                    if let Ok(out) = TerminalWsFrame::Data(txt.as_bytes().to_vec()).encode()
                        && browser_tx
                            .send(AxumWsMessage::Binary(out.into()))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                TungMsg::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = b2u => {},
        _ = u2b => {},
    }

    let _ = repo
        .close_session(session_id, "closed", "k8s_exec_ended")
        .await;
}

fn build_k8s_ws_base(host: &str, port: i32) -> String {
    let trimmed = host.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("http://") {
        if rest.contains(':') {
            format!("ws://{rest}")
        } else {
            format!("ws://{rest}:{port}")
        }
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        if rest.contains(':') {
            format!("wss://{rest}")
        } else {
            format!("wss://{rest}:{port}")
        }
    } else {
        format!("wss://{trimmed}:{port}")
    }
}

/// `ANY /api/v1/k8s/{asset_id}` — proxy requests targeting the Kubernetes API root (`/`).
#[allow(clippy::too_many_arguments)]
pub async fn proxy_k8s_root(
    State(state): State<AppState>,
    VerifiedUser(user): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(asset_id): Path<Uuid>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let resp = state
        .k8s_proxy
        .proxy_request(
            &user,
            asset_id,
            &method,
            "/",
            uri.query(),
            &headers,
            body,
            &client_ip,
        )
        .await?;
    Ok((
        resp.status,
        [(header::CONTENT_TYPE, resp.content_type)],
        resp.body,
    )
        .into_response())
}

/// `ANY /api/v1/k8s/{asset_id}/{*path}` — authorize, audit, inject ServiceAccount token, and proxy to K8s API.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_k8s_path(
    State(state): State<AppState>,
    VerifiedUser(user): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, path)): Path<(Uuid, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let resp = state
        .k8s_proxy
        .proxy_request(
            &user,
            asset_id,
            &method,
            &path,
            uri.query(),
            &headers,
            body,
            &client_ip,
        )
        .await?;
    Ok((
        resp.status,
        [(header::CONTENT_TYPE, resp.content_type)],
        resp.body,
    )
        .into_response())
}

#[derive(Debug, sqlx::FromRow)]
struct K8sAuditRow {
    id: Uuid,
    session_id: Uuid,
    user_id: Uuid,
    asset_id: Uuid,
    namespace: String,
    resource_kind: String,
    resource_name: String,
    verb: String,
    request_path: String,
    status_code: i32,
    client_ip: String,
    created_at: chrono::DateTime<Utc>,
}

/// `GET /api/v1/audit/k8s` — list structured Kubernetes verb/namespace audit events.
pub async fn list_k8s_audit_events(
    State(state): State<AppState>,
    VerifiedUser(user): VerifiedUser,
) -> ApiResult<Json<Vec<picket_api_types::K8sAuditEventDto>>> {
    let is_priv = user.role.as_str() == "admin" || user.role.as_str() == "auditor";
    let rows = if is_priv {
        sqlx::query_as::<_, K8sAuditRow>(
            "SELECT * FROM k8s_audit_events ORDER BY created_at DESC LIMIT 200",
        )
        .fetch_all(&state.pool)
        .await
    } else {
        sqlx::query_as::<_, K8sAuditRow>(
            "SELECT * FROM k8s_audit_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT 200",
        )
        .bind(user.id)
        .fetch_all(&state.pool)
        .await
    }
    .map_err(|e| {
        ApiError(AppError::Storage(format!(
            "list k8s_audit_events failed: {e}"
        )))
    })?;

    Ok(Json(
        rows.into_iter()
            .map(|r| picket_api_types::K8sAuditEventDto {
                id: r.id,
                session_id: r.session_id,
                user_id: r.user_id,
                asset_id: r.asset_id,
                namespace: r.namespace,
                resource_kind: r.resource_kind,
                resource_name: r.resource_name,
                verb: r.verb,
                request_path: r.request_path,
                status_code: r.status_code,
                client_ip: r.client_ip,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

/// `POST /api/v1/k8s/{asset_id}/client-cert` — issue a short-lived X.509 client certificate & embedded kubeconfig (`tsh kube login` parity).
pub async fn issue_k8s_client_cert(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path(asset_id): Path<Uuid>,
) -> ApiResult<Json<picket_api_types::K8sClientCertResponse>> {
    use base64::Engine as _;

    let asset = state
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .filter(|a| a.protocol == "k8s")
        .ok_or_else(|| {
            ApiError(AppError::NotFound(
                "Kubernetes cluster asset not found".into(),
            ))
        })?;

    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let has_approved_ticket = state
        .repo
        .has_active_jit_ticket(principal.id, asset.id, &principal.username, "k8s:read")
        .await?;
    let decision = state
        .policy_evaluator
        .authorize(
            &to_eval_principal(&principal),
            "k8s:read",
            &EvalResource {
                asset_id: asset.id,
                asset_name: asset.name.clone(),
                env: asset.env.clone(),
                protocol: asset.protocol.clone(),
                os_account: principal.username.clone(),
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
        return Err(ApiError(AppError::Forbidden(format!(
            "Cedar policy denied k8s:read client-cert for cluster '{}'",
            asset.name
        ))));
    }

    let issued = state
        .x509_ca
        .issue_agent_cert(principal.id, &format!("k8s-user-{}", principal.username), 1)
        .await?;

    let ca_b64 = base64::engine::general_purpose::STANDARD.encode(issued.ca_cert_pem.as_bytes());
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(issued.cert_pem.as_bytes());
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(issued.key_pem.as_bytes());
    let server_url = format!(
        "{}/api/v1/k8s/{}",
        state.public_url.trim_end_matches('/'),
        asset.id
    );
    let kubeconfig_yaml = format!(
        "apiVersion: v1\n\
kind: Config\n\
clusters:\n\
- name: {name}\n\
  cluster:\n\
    server: {server_url}\n\
    certificate-authority-data: {ca_b64}\n\
users:\n\
- name: {user}\n\
  user:\n\
    client-certificate-data: {cert_b64}\n\
    client-key-data: {key_b64}\n\
contexts:\n\
- name: {name}\n\
  context:\n\
    cluster: {name}\n\
    user: {user}\n\
current-context: {name}\n",
        name = asset.name,
        user = principal.username,
    );

    let _ = state
        .repo
        .insert_audit_event(picket_db::NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "k8s.client_cert.issue",
            target_type: "asset",
            target_id: Some(&asset.name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "fingerprint_sha256": issued.fingerprint_sha256,
                "expires_at": issued.expires_at,
            }),
        })
        .await;

    Ok(Json(picket_api_types::K8sClientCertResponse {
        cert_pem: issued.cert_pem,
        key_pem: issued.key_pem,
        ca_cert_pem: issued.ca_cert_pem,
        expires_at: issued.expires_at,
        kubeconfig_yaml,
    }))
}
