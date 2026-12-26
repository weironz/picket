//! Zero-Trust Kubernetes API Reverse Proxy (`picket-gateway-k8s`).
//!
//! Authenticates Picket users (Cookie or Bearer), enforces Cedar `k8s:read` / `k8s:write` + live JIT tickets,
//! injects Vault-sealed ServiceAccount Bearer tokens upstream transparently, and audits every API call.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode};
use chrono::{Timelike, Utc};
use picket_audit::{AsyncCommandWriter, CommandRiskMatcher, RiskDisposition};
use picket_core::{AppError, new_id_v7};
use picket_db::{NewAuditEvent, PicketRepo, SessionRow};
use picket_iam::AuthenticatedPrincipal;
use picket_policy::{EvalContext, EvalPrincipal, EvalResource, PolicyEvaluator};
use picket_vault::VaultService;
use tracing::{info, warn};
use uuid::Uuid;

/// Outcome returned by `K8sProxyService::proxy_request`.
pub struct K8sProxyResponse {
    pub status: StatusCode,
    pub content_type: String,
    pub body: Bytes,
}

/// Zero-Trust Kubernetes API reverse proxy service.
#[derive(Clone)]
pub struct K8sProxyService {
    node_id: String,
    repo: PicketRepo,
    vault: VaultService,
    policy: PolicyEvaluator,
    risk_matcher: CommandRiskMatcher,
    command_writer: AsyncCommandWriter,
    http: reqwest::Client,
}

impl K8sProxyService {
    pub fn new(
        node_id: String,
        repo: PicketRepo,
        vault: VaultService,
        policy: PolicyEvaluator,
        risk_matcher: CommandRiskMatcher,
        command_writer: AsyncCommandWriter,
    ) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .danger_accept_invalid_certs(true) // K8s clusters commonly use internal self-signed CA certs
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build K8s HTTP client: {e}")))?;
        Ok(Self {
            node_id,
            repo,
            vault,
            policy,
            risk_matcher,
            command_writer,
            http,
        })
    }

    /// Generate a ready-to-use `kubeconfig` YAML pointing `kubectl` at Picket's Zero-Trust K8s proxy.
    pub async fn generate_kubeconfig(
        &self,
        public_url: &str,
        asset_id: Uuid,
        session_token: &str,
    ) -> Result<String, AppError> {
        let asset = self
            .repo
            .find_asset_by_id(asset_id)
            .await?
            .filter(|a| a.protocol == "k8s")
            .ok_or_else(|| AppError::NotFound("Kubernetes cluster asset not found".into()))?;

        let proxy_server = format!(
            "{}/api/v1/k8s/{}",
            public_url.trim_end_matches('/'),
            asset.id
        );
        Ok(format!(
            "apiVersion: v1\n\
kind: Config\n\
clusters:\n\
- name: {name}\n\
  cluster:\n\
    server: {proxy_server}\n\
users:\n\
- name: picket-user\n\
  user:\n\
    token: {session_token}\n\
contexts:\n\
- name: {name}\n\
  context:\n\
    cluster: {name}\n\
    user: picket-user\n\
current-context: {name}\n",
            name = asset.name
        ))
    }

    /// Authorize, audit, and transparently proxy a single Kubernetes API call with Vault Bearer Token injection.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request(
        &self,
        principal: &AuthenticatedPrincipal,
        asset_id: Uuid,
        method: &Method,
        api_path: &str,
        query: Option<&str>,
        req_headers: &HeaderMap,
        req_body: Bytes,
        client_ip: &str,
    ) -> Result<K8sProxyResponse, AppError> {
        let asset = self
            .repo
            .find_asset_by_id(asset_id)
            .await?
            .filter(|a| a.protocol == "k8s")
            .ok_or_else(|| AppError::NotFound("Kubernetes cluster asset not found".into()))?;

        let accounts = self.repo.list_asset_accounts_for_asset(asset.id).await?;
        let account = accounts.into_iter().next().ok_or_else(|| {
            AppError::Config(format!(
                "Kubernetes asset '{}' has no configured ServiceAccount credential",
                asset.name
            ))
        })?;

        let is_read = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        let cedar_action = if is_read { "k8s:read" } else { "k8s:write" };

        let tags: BTreeMap<String, String> =
            serde_json::from_value(asset.tags.clone()).unwrap_or_default();
        let has_approved_ticket = self
            .repo
            .has_active_jit_ticket(principal.id, asset.id, &account.os_username, cedar_action)
            .await?;

        let decision = self
            .policy
            .authorize(
                &EvalPrincipal {
                    id: principal.id,
                    username: principal.username.clone(),
                    principal_type: principal.principal_type.as_str().to_owned(),
                    role: principal.role.as_str().to_owned(),
                    groups: principal.groups.clone(),
                },
                cedar_action,
                &EvalResource {
                    asset_id: asset.id,
                    asset_name: asset.name.clone(),
                    env: asset.env.clone(),
                    protocol: asset.protocol.clone(),
                    os_account: account.os_username.clone(),
                    tags,
                },
                &EvalContext {
                    client_ip: client_ip.to_owned(),
                    mfa_verified: principal.mfa_verified,
                    local_hour: i64::from(Utc::now().hour()),
                    has_approved_ticket,
                },
            )
            .await?;

        let normalized_path = format!("/{}", api_path.trim_start_matches('/'));
        let audit_cmd = format!("{method} {normalized_path}");

        if !decision.is_allowed() {
            let _ = self
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: Some(principal.id),
                    event_type: "k8s.policy.deny",
                    target_type: "asset",
                    target_id: Some(&asset.name),
                    client_ip: Some(client_ip),
                    decision: "deny",
                    detail: serde_json::json!({
                        "action": cedar_action,
                        "request": audit_cmd,
                    }),
                })
                .await;
            return Err(AppError::Forbidden(format!(
                "Cedar policy denied {cedar_action} on Kubernetes cluster '{}'",
                asset.name
            )));
        }

        // Deterministic command risk check (blocks e.g. custom rules targeting `DELETE /api/v1/namespaces/...`)
        let risk_eval = self.risk_matcher.evaluate(&audit_cmd).await;
        if risk_eval.disposition >= RiskDisposition::Block {
            let rule = risk_eval
                .matched_rule
                .unwrap_or_else(|| "risk_policy".into());
            warn!(user = %principal.username, cluster = %asset.name, %audit_cmd, %rule, "blocked high-risk K8s API call");
            return Err(AppError::Forbidden(format!(
                "Kubernetes API call blocked by risk rule '{rule}'"
            )));
        }

        // Decrypt Vault-sealed ServiceAccount Bearer Token
        let sa_token = match (
            account.dek_id,
            account.ciphertext.as_deref(),
            account.nonce.as_deref(),
        ) {
            (Some(dek_id), Some(ct), Some(nonce)) => {
                let plain = self
                    .vault
                    .open_account_secret(account.id, dek_id, ct, nonce)
                    .await?;
                Some(plain.expose_str().trim().to_owned())
            }
            _ => None,
        };

        let upstream_base = build_k8s_upstream_base(&asset.host, asset.port);
        let mut upstream_url = format!("{upstream_base}{normalized_path}");
        if let Some(q) = query.filter(|q| !q.is_empty()) {
            upstream_url.push('?');
            upstream_url.push_str(q);
        }

        let reqwest_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
            .map_err(|e| AppError::BadRequest(format!("unsupported HTTP method: {e}")))?;

        let mut upstream_req = self.http.request(reqwest_method, &upstream_url);
        if let Some(ref token) = sa_token {
            upstream_req = upstream_req.bearer_auth(token);
        }
        if let Some(ct) = req_headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
        {
            upstream_req = upstream_req.header("content-type", ct);
        }
        if let Some(accept) = req_headers.get("accept").and_then(|v| v.to_str().ok()) {
            upstream_req = upstream_req.header("accept", accept);
        }
        if !req_body.is_empty() {
            upstream_req = upstream_req.body(req_body);
        }

        // Audit session + API call
        let session_id = new_id_v7();
        let started_at = Utc::now();
        let _ = self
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
                client_source: "k8s_proxy".into(),
                client_ip: client_ip.to_owned(),
                gateway_node_id: self.node_id.clone(),
                status: "active".into(),
                ai_risk_summary: None,
                started_at,
                ended_at: None,
                close_reason: None,
            })
            .await;

        self.command_writer
            .record(
                session_id,
                0,
                "k8s_api",
                audit_cmd.clone(),
                risk_eval.disposition.as_str(),
            )
            .await;

        let resp = upstream_req.send().await.map_err(|e| {
            AppError::Protocol(format!(
                "failed to reach upstream Kubernetes API '{}': {e}",
                asset.name
            ))
        })?;
        let status =
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_owned();
        let body = resp
            .bytes()
            .await
            .map_err(|e| AppError::Protocol(format!("failed to read K8s API response: {e}")))?;

        let _ = self
            .repo
            .close_session(
                session_id,
                "closed",
                &format!("k8s_http_{}", status.as_u16()),
            )
            .await;

        info!(
            %session_id,
            user = %principal.username,
            cluster = %asset.name,
            %audit_cmd,
            status = status.as_u16(),
            "proxied Kubernetes API request"
        );

        Ok(K8sProxyResponse {
            status,
            content_type,
            body,
        })
    }
}

fn build_k8s_upstream_base(host: &str, port: i32) -> String {
    let trimmed = host.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        // If explicit scheme is stored in `host`, honor it (append port only if host has no explicit port).
        let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
        if after_scheme.contains(':') {
            trimmed.to_owned()
        } else {
            format!("{trimmed}:{port}")
        }
    } else {
        format!("https://{trimmed}:{port}")
    }
}
