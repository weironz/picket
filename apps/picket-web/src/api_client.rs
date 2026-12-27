use dioxus::document;
use picket_api_types::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ApiClientError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for ApiClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}

async fn request_json<T: DeserializeOwned>(
    method: &str,
    url: &str,
    body: Option<serde_json::Value>,
) -> Result<T, ApiClientError> {
    let method_js = serde_json::to_string(method).unwrap_or_else(|_| "\"GET\"".into());
    let url_js = serde_json::to_string(url).unwrap_or_else(|_| "\"/\"".into());
    let body_js = match body {
        Some(v) => serde_json::to_string(&v).unwrap_or_else(|_| "null".into()),
        None => "null".to_string(),
    };

    let script = format!(
        r#"const opts = {{ method: {method_js}, credentials: "same-origin", headers: {{ "Accept": "application/json" }} }};
const payload = {body_js};
if (payload !== null && payload !== undefined) {{
  opts.headers["Content-Type"] = "application/json";
  opts.body = JSON.stringify(payload);
}}
const resp = await fetch({url_js}, opts);
const text = await resp.text();
let json = null;
try {{ json = text ? JSON.parse(text) : null; }} catch (_) {{}}
return {{ ok: resp.ok, status: resp.status, text, json }};"#
    );

    let val: serde_json::Value = document::eval(&script).await.map_err(|e| ApiClientError {
        status: 0,
        message: format!("网络请求异常: {e:?}"),
    })?;

    let ok = val
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let status = val
        .get("status")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u16;

    if !ok {
        let msg = val
            .get("json")
            .and_then(|j| j.get("error").or_else(|| j.get("message")))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .or_else(|| {
                val.get("text")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| "Request failed".to_string());
        return Err(ApiClientError {
            status,
            message: msg,
        });
    }

    let json_val = val.get("json").cloned().unwrap_or(serde_json::Value::Null);
    serde_json::from_value(json_val).map_err(|e| ApiClientError {
        status,
        message: format!("Failed to parse API response: {e}"),
    })
}

async fn request_text(method: &str, url: &str) -> Result<String, ApiClientError> {
    let method_js = serde_json::to_string(method).unwrap_or_else(|_| "\"GET\"".into());
    let url_js = serde_json::to_string(url).unwrap_or_else(|_| "\"/\"".into());
    let script = format!(
        r#"const resp = await fetch({url_js}, {{ method: {method_js}, credentials: "same-origin" }});
const text = await resp.text();
return {{ ok: resp.ok, status: resp.status, text }};"#
    );
    let val: serde_json::Value = document::eval(&script).await.map_err(|e| ApiClientError {
        status: 0,
        message: format!("网络请求异常: {e:?}"),
    })?;
    let ok = val
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let status = val
        .get("status")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u16;
    let text = val
        .get("text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !ok {
        return Err(ApiClientError {
            status,
            message: text,
        });
    }
    Ok(text)
}

fn to_val<B: Serialize>(body: &B) -> Option<serde_json::Value> {
    serde_json::to_value(body).ok()
}

pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

// === Auth, MFA & CA ===
pub async fn login(req: &LoginRequest) -> Result<LoginResponse, ApiClientError> {
    request_json("POST", "/api/v1/auth/login", to_val(req)).await
}

pub async fn logout() -> Result<serde_json::Value, ApiClientError> {
    request_json("POST", "/api/v1/auth/logout", None).await
}

pub async fn me() -> Result<LoginResponse, ApiClientError> {
    request_json("GET", "/api/v1/auth/me", None).await
}

pub async fn totp_setup() -> Result<TotpSetupResponse, ApiClientError> {
    request_json("POST", "/api/v1/auth/totp/setup", None).await
}

pub async fn totp_verify(req: &VerifyTotpRequest) -> Result<serde_json::Value, ApiClientError> {
    request_json("POST", "/api/v1/auth/totp/verify", to_val(req)).await
}

pub async fn get_ssh_user_ca() -> Result<SshCaPublicKeyResponse, ApiClientError> {
    request_json("GET", "/api/v1/ca/ssh-user", None).await
}

// === Users & Groups ===
pub async fn list_users() -> Result<Vec<UserDto>, ApiClientError> {
    request_json("GET", "/api/v1/users", None).await
}

pub async fn create_user(req: &CreateUserRequest) -> Result<UserDto, ApiClientError> {
    request_json("POST", "/api/v1/users", to_val(req)).await
}

pub async fn delete_user(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/users/{id}"), None).await
}

pub async fn list_groups() -> Result<Vec<UserGroupDto>, ApiClientError> {
    request_json("GET", "/api/v1/groups", None).await
}

pub async fn create_group(req: &CreateGroupRequest) -> Result<UserGroupDto, ApiClientError> {
    request_json("POST", "/api/v1/groups", to_val(req)).await
}

pub async fn update_group_members(
    group_id: Uuid,
    req: &UpdateGroupMembersRequest,
) -> Result<serde_json::Value, ApiClientError> {
    request_json(
        "PUT",
        &format!("/api/v1/groups/{group_id}/members"),
        to_val(req),
    )
    .await
}

// === Assets & Vault Accounts ===
pub async fn list_assets() -> Result<Vec<AssetDto>, ApiClientError> {
    request_json("GET", "/api/v1/assets", None).await
}

pub async fn create_asset(req: &CreateAssetRequest) -> Result<AssetDto, ApiClientError> {
    request_json("POST", "/api/v1/assets", to_val(req)).await
}

pub async fn delete_asset(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/assets/{id}"), None).await
}

pub async fn create_asset_account(
    asset_id: Uuid,
    req: &CreateAssetAccountRequest,
) -> Result<AssetAccountDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/assets/{asset_id}/accounts"),
        to_val(req),
    )
    .await
}

pub async fn delete_asset_account(
    asset_id: Uuid,
    account_id: Uuid,
) -> Result<serde_json::Value, ApiClientError> {
    request_json(
        "DELETE",
        &format!("/api/v1/assets/{asset_id}/accounts/{account_id}"),
        None,
    )
    .await
}

pub async fn rotate_account_secret(
    asset_id: Uuid,
    account_id: Uuid,
    req: &RotateAccountSecretRequest,
) -> Result<RotateAccountSecretResponse, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/assets/{asset_id}/accounts/{account_id}/rotate"),
        to_val(req),
    )
    .await
}

pub async fn bulk_import_assets(
    req: &BulkImportAssetsRequest,
) -> Result<BulkImportAssetsResponse, ApiClientError> {
    request_json("POST", "/api/v1/assets/import", to_val(req)).await
}

pub async fn list_asset_groups() -> Result<Vec<AssetGroupDto>, ApiClientError> {
    request_json("GET", "/api/v1/asset-groups", None).await
}

pub async fn create_asset_group(
    req: &CreateAssetGroupRequest,
) -> Result<AssetGroupDto, ApiClientError> {
    request_json("POST", "/api/v1/asset-groups", to_val(req)).await
}

pub async fn delete_asset_group(id: Uuid) -> Result<(), ApiClientError> {
    let _ = request_text("DELETE", &format!("/api/v1/asset-groups/{id}")).await?;
    Ok(())
}

pub async fn list_public_sso_providers() -> Result<Vec<PublicSsoProviderDto>, ApiClientError> {
    request_json("GET", "/api/v1/auth/oidc/providers", None).await
}

pub async fn list_sso_providers() -> Result<Vec<SsoProviderDto>, ApiClientError> {
    request_json("GET", "/api/v1/sso/providers", None).await
}

pub async fn create_sso_provider(
    req: &CreateSsoProviderRequest,
) -> Result<SsoProviderDto, ApiClientError> {
    request_json("POST", "/api/v1/sso/providers", to_val(req)).await
}

pub async fn delete_sso_provider(id: Uuid) -> Result<(), ApiClientError> {
    let _ = request_text("DELETE", &format!("/api/v1/sso/providers/{id}")).await?;
    Ok(())
}

pub async fn execute_web_sql(
    asset_id: Uuid,
    account_id: Uuid,
    req: &WebSqlQueryRequest,
) -> Result<WebSqlQueryResponse, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/db/{asset_id}/{account_id}/query"),
        to_val(req),
    )
    .await
}

// === Cedar Policies & Command Risk Rules ===
pub async fn list_policies() -> Result<Vec<PolicyDto>, ApiClientError> {
    request_json("GET", "/api/v1/policies", None).await
}

pub async fn create_policy(req: &UpsertPolicyRequest) -> Result<PolicyDto, ApiClientError> {
    request_json("POST", "/api/v1/policies", to_val(req)).await
}

pub async fn update_policy(
    id: Uuid,
    req: &UpsertPolicyRequest,
) -> Result<PolicyDto, ApiClientError> {
    request_json("PUT", &format!("/api/v1/policies/{id}"), to_val(req)).await
}

pub async fn delete_policy(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/policies/{id}"), None).await
}

pub async fn simulate_policy(
    req: &SimulatePolicyRequest,
) -> Result<SimulatePolicyResponse, ApiClientError> {
    request_json("POST", "/api/v1/policies/simulate", to_val(req)).await
}

pub async fn list_command_rules() -> Result<Vec<CommandRuleDto>, ApiClientError> {
    request_json("GET", "/api/v1/command-rules", None).await
}

pub async fn create_command_rule(
    req: &CreateCommandRuleRequest,
) -> Result<CommandRuleDto, ApiClientError> {
    request_json("POST", "/api/v1/command-rules", to_val(req)).await
}

pub async fn delete_command_rule(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/command-rules/{id}"), None).await
}

// === Tickets, Sessions & Audit ===
pub async fn create_ticket(
    req: &CreateTicketRequest,
) -> Result<CreateTicketResponse, ApiClientError> {
    request_json("POST", "/api/v1/sessions/ticket", to_val(req)).await
}

pub async fn list_sessions(status: Option<&str>) -> Result<Vec<SessionDto>, ApiClientError> {
    let url = match status {
        Some(st) => format!("/api/v1/sessions?status={}", encode_uri_component(st)),
        None => "/api/v1/sessions".to_string(),
    };
    request_json("GET", &url, None).await
}

pub async fn get_session(id: Uuid) -> Result<SessionDto, ApiClientError> {
    request_json("GET", &format!("/api/v1/sessions/{id}"), None).await
}

pub async fn terminate_session(
    id: Uuid,
    reason: &str,
) -> Result<serde_json::Value, ApiClientError> {
    let req = TerminateSessionRequest {
        reason: reason.to_string(),
    };
    request_json(
        "POST",
        &format!("/api/v1/sessions/{id}/terminate"),
        to_val(&req),
    )
    .await
}

pub async fn search_commands(
    q: Option<&str>,
    session_id: Option<Uuid>,
) -> Result<PageResponse<SessionCommandDto>, ApiClientError> {
    let mut params = Vec::new();
    if let Some(search) = q.filter(|s| !s.trim().is_empty()) {
        params.push(format!("q={}", encode_uri_component(search.trim())));
    }
    if let Some(sid) = session_id {
        params.push(format!("session_id={sid}"));
    }
    let url = if params.is_empty() {
        "/api/v1/audit/commands?page_size=100".to_string()
    } else {
        format!("/api/v1/audit/commands?page_size=100&{}", params.join("&"))
    };
    request_json("GET", &url, None).await
}

pub async fn list_audit_events() -> Result<Vec<AuditEventDto>, ApiClientError> {
    request_json("GET", "/api/v1/audit/events?limit=100", None).await
}

pub async fn fetch_recording_cast(session_id: Uuid) -> Result<String, ApiClientError> {
    request_text(
        "GET",
        &format!("/api/v1/audit/recordings/{session_id}/stream"),
    )
    .await
}

pub async fn analyze_session_risk(
    session_id: Uuid,
) -> Result<SessionRiskSummaryDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/audit/sessions/{session_id}/analyze"),
        None,
    )
    .await
}

pub async fn fetch_kubeconfig(asset_id: Uuid) -> Result<String, ApiClientError> {
    request_text("GET", &format!("/api/v1/k8s/{asset_id}/kubeconfig")).await
}

pub async fn list_k8s_pods(
    asset_id: Uuid,
    namespace: &str,
) -> Result<Vec<K8sPodSummaryDto>, ApiClientError> {
    let url = format!(
        "/api/v1/k8s/{asset_id}/pods?namespace={}",
        encode_uri_component(namespace)
    );
    request_json("GET", &url, None).await
}

// === Streaming Web SFTP ===
pub async fn sftp_ls(
    asset_id: Uuid,
    account_id: Uuid,
    path: &str,
) -> Result<Vec<SftpEntryDto>, ApiClientError> {
    let url = format!(
        "/api/v1/sftp/{asset_id}/{account_id}/ls?path={}",
        encode_uri_component(path)
    );
    request_json("GET", &url, None).await
}

pub async fn sftp_rm(
    asset_id: Uuid,
    account_id: Uuid,
    path: &str,
) -> Result<serde_json::Value, ApiClientError> {
    let url = format!(
        "/api/v1/sftp/{asset_id}/{account_id}/rm?path={}",
        encode_uri_component(path)
    );
    request_json("DELETE", &url, None).await
}

pub async fn copy_to_clipboard(text: &str) {
    let text_js = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into());
    let _ = document::eval(&format!("window.PicketBridge.copyText({text_js});")).await;
}

// === Reverse-Tunnel Agents ===
pub async fn list_agents() -> Result<Vec<AgentDto>, ApiClientError> {
    request_json("GET", "/api/v1/agents", None).await
}

pub async fn create_agent_token(
    req: &CreateAgentTokenRequest,
) -> Result<CreateAgentTokenResponse, ApiClientError> {
    request_json("POST", "/api/v1/agents/tokens", to_val(req)).await
}

pub async fn revoke_agent(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/agents/{id}"), None).await
}

// === JIT Temporary Access Approvals & Webhooks ===
pub async fn list_jit_requests(
    status: Option<&str>,
) -> Result<Vec<AccessRequestDto>, ApiClientError> {
    let url = match status.filter(|s| !s.is_empty()) {
        Some(st) => format!("/api/v1/jit/requests?status={}", encode_uri_component(st)),
        None => "/api/v1/jit/requests".to_string(),
    };
    request_json("GET", &url, None).await
}

pub async fn create_jit_request(
    req: &CreateAccessRequestPayload,
) -> Result<AccessRequestDto, ApiClientError> {
    request_json("POST", "/api/v1/jit/requests", to_val(req)).await
}

pub async fn approve_jit_request(id: Uuid, note: &str) -> Result<AccessRequestDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/jit/requests/{id}/approve"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn deny_jit_request(id: Uuid, note: &str) -> Result<AccessRequestDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/jit/requests/{id}/deny"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn revoke_jit_request(id: Uuid, note: &str) -> Result<AccessRequestDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/jit/requests/{id}/revoke"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn list_webhooks() -> Result<Vec<WebhookChannelDto>, ApiClientError> {
    request_json("GET", "/api/v1/webhooks", None).await
}

pub async fn create_webhook(
    req: &CreateWebhookChannelRequest,
) -> Result<WebhookChannelDto, ApiClientError> {
    request_json("POST", "/api/v1/webhooks", to_val(req)).await
}

pub async fn delete_webhook(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/webhooks/{id}"), None).await
}

// === PAM for AI (MCP) & NL-to-Cedar Drafting ===
pub async fn list_mcp_tokens() -> Result<Vec<McpTokenDto>, ApiClientError> {
    request_json("GET", "/api/v1/mcp/tokens", None).await
}

pub async fn create_mcp_token(
    req: &CreateMcpTokenRequest,
) -> Result<CreateMcpTokenResponse, ApiClientError> {
    request_json("POST", "/api/v1/mcp/tokens", to_val(req)).await
}

pub async fn revoke_mcp_token(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/mcp/tokens/{id}"), None).await
}

pub async fn list_mcp_approvals() -> Result<Vec<McpApprovalDto>, ApiClientError> {
    request_json("GET", "/api/v1/mcp/approvals", None).await
}

pub async fn approve_mcp_write(id: Uuid, note: &str) -> Result<McpApprovalDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/mcp/approvals/{id}/approve"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn deny_mcp_write(id: Uuid, note: &str) -> Result<McpApprovalDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/mcp/approvals/{id}/deny"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn draft_policy(prompt: &str) -> Result<DraftPolicyResponse, ApiClientError> {
    request_json(
        "POST",
        "/api/v1/policies/draft",
        to_val(&DraftPolicyRequest {
            prompt: prompt.to_string(),
        }),
    )
    .await
}

// === WebAuthn / Passkey Passwordless Auth ===
pub async fn list_passkeys() -> Result<Vec<PasskeyCredentialDto>, ApiClientError> {
    request_json("GET", "/api/v1/auth/passkeys", None).await
}

pub async fn delete_passkey(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/auth/passkeys/{id}"), None).await
}

pub async fn register_passkey_browser(label: &str) -> Result<PasskeyCredentialDto, ApiClientError> {
    let label_js = serde_json::to_string(label).unwrap_or_else(|_| "\"Passkey\"".into());
    let script = format!(
        "for (let i = 0; i < 100 && !window.PicketBridge; i++) await new Promise(r => setTimeout(r, 50)); \
         if (!window.PicketBridge) return {{ ok: false, error: '浏览器桥接脚本尚未加载完成，请稍后重试' }}; \
         return await window.PicketBridge.registerPasskey({label_js});"
    );
    let val = document::eval(&script).await.map_err(|e| ApiClientError {
        status: 0,
        message: format!("JS 桥接调用失败: {e}"),
    })?;
    if val["ok"].as_bool() == Some(true) {
        serde_json::from_value(val["data"].clone()).map_err(|e| ApiClientError {
            status: 0,
            message: format!("解析 Passkey 响应失败: {e}"),
        })
    } else {
        Err(ApiClientError {
            status: 400,
            message: val["error"]
                .as_str()
                .unwrap_or("Passkey 注册取消或失败")
                .to_string(),
        })
    }
}

pub async fn login_passkey_browser(username: &str) -> Result<LoginResponse, ApiClientError> {
    let user_js = serde_json::to_string(username).unwrap_or_else(|_| "\"\"".into());
    let script = format!(
        "for (let i = 0; i < 100 && !window.PicketBridge; i++) await new Promise(r => setTimeout(r, 50)); \
         if (!window.PicketBridge) return {{ ok: false, error: '浏览器桥接脚本尚未加载完成，请稍后重试' }}; \
         return await window.PicketBridge.loginPasskey({user_js});"
    );
    let val = document::eval(&script).await.map_err(|e| ApiClientError {
        status: 0,
        message: format!("JS 桥接调用失败: {e}"),
    })?;
    if val["ok"].as_bool() == Some(true) {
        serde_json::from_value(val["data"].clone()).map_err(|e| ApiClientError {
            status: 0,
            message: format!("解析 Passkey 登录响应失败: {e}"),
        })
    } else {
        Err(ApiClientError {
            status: 401,
            message: val["error"]
                .as_str()
                .unwrap_or("Passkey 登录取消或失败")
                .to_string(),
        })
    }
}

// === Phase 5: Zero-Trust Web Apps, Live Command Approvals, Rotation Schedules, K8s Audit & RDP Replay ===

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RdpRecordedFrameDto {
    pub offset_ms: u64,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub png_base64: String,
}

pub async fn list_web_apps() -> Result<Vec<WebAppDto>, ApiClientError> {
    request_json("GET", "/api/v1/web-apps", None).await
}

pub async fn create_web_app(req: &CreateWebAppRequest) -> Result<WebAppDto, ApiClientError> {
    request_json("POST", "/api/v1/web-apps", to_val(req)).await
}

pub async fn delete_web_app(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/web-apps/{id}"), None).await
}

pub async fn list_command_approvals() -> Result<Vec<CommandApprovalDto>, ApiClientError> {
    request_json("GET", "/api/v1/command-approvals", None).await
}

pub async fn approve_command(id: Uuid, note: &str) -> Result<CommandApprovalDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/command-approvals/{id}/approve"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn deny_command(id: Uuid, note: &str) -> Result<CommandApprovalDto, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/command-approvals/{id}/deny"),
        to_val(&DecideAccessRequestPayload {
            note: note.to_string(),
        }),
    )
    .await
}

pub async fn list_rotation_schedules() -> Result<Vec<RotationScheduleDto>, ApiClientError> {
    request_json("GET", "/api/v1/rotation-schedules", None).await
}

pub async fn upsert_rotation_schedule(
    req: &CreateRotationScheduleRequest,
) -> Result<RotationScheduleDto, ApiClientError> {
    request_json("POST", "/api/v1/rotation-schedules", to_val(req)).await
}

pub async fn delete_rotation_schedule(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/rotation-schedules/{id}"), None).await
}

pub async fn list_k8s_audit_events() -> Result<Vec<K8sAuditEventDto>, ApiClientError> {
    request_json("GET", "/api/v1/audit/k8s?limit=200", None).await
}

pub async fn fetch_rdp_recording_frames(
    session_id: Uuid,
) -> Result<Vec<RdpRecordedFrameDto>, ApiClientError> {
    request_json(
        "GET",
        &format!("/api/v1/audit/recordings/{session_id}/rdp-frames"),
        None,
    )
    .await
}

// === Phase 6: Machine ID (`picket-agent bot` / `tbot`) ===

pub async fn list_bots() -> Result<Vec<MachineBotDto>, ApiClientError> {
    request_json("GET", "/api/v1/bots", None).await
}

pub async fn create_bot(
    req: &CreateMachineBotRequest,
) -> Result<CreateMachineBotResponse, ApiClientError> {
    request_json("POST", "/api/v1/bots", to_val(req)).await
}

pub async fn delete_bot(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/bots/{id}"), None).await
}

// === Phase 7: Native LDAP/AD, External Secret Managers & Global PQC Policy ===

pub async fn list_ldap_providers() -> Result<Vec<LdapProviderDto>, ApiClientError> {
    request_json("GET", "/api/v1/ldap/providers", None).await
}

pub async fn create_ldap_provider(
    req: &CreateLdapProviderRequest,
) -> Result<LdapProviderDto, ApiClientError> {
    request_json("POST", "/api/v1/ldap/providers", to_val(req)).await
}

pub async fn delete_ldap_provider(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/ldap/providers/{id}"), None).await
}

pub async fn test_ldap_provider(id: Uuid) -> Result<ConnectionTestResultDto, ApiClientError> {
    request_json("POST", &format!("/api/v1/ldap/providers/{id}/test"), None).await
}

pub async fn sync_ldap_provider(id: Uuid) -> Result<LdapSyncResultDto, ApiClientError> {
    request_json("POST", &format!("/api/v1/ldap/providers/{id}/sync"), None).await
}

pub async fn list_secret_providers() -> Result<Vec<ExternalSecretProviderDto>, ApiClientError> {
    request_json("GET", "/api/v1/secret-providers", None).await
}

pub async fn create_secret_provider(
    req: &CreateExternalSecretProviderRequest,
) -> Result<ExternalSecretProviderDto, ApiClientError> {
    request_json("POST", "/api/v1/secret-providers", to_val(req)).await
}

pub async fn delete_secret_provider(id: Uuid) -> Result<serde_json::Value, ApiClientError> {
    request_json("DELETE", &format!("/api/v1/secret-providers/{id}"), None).await
}

pub async fn test_secret_provider(id: Uuid) -> Result<ConnectionTestResultDto, ApiClientError> {
    request_json("POST", &format!("/api/v1/secret-providers/{id}/test"), None).await
}

pub async fn fetch_secret_provider_preview(
    id: Uuid,
    req: &FetchExternalSecretRequest,
) -> Result<FetchExternalSecretResponse, ApiClientError> {
    request_json(
        "POST",
        &format!("/api/v1/secret-providers/{id}/fetch"),
        to_val(req),
    )
    .await
}

pub async fn get_pqc_policy() -> Result<PqcPolicyDto, ApiClientError> {
    request_json("GET", "/api/v1/settings/pqc", None).await
}

pub async fn update_pqc_policy(
    req: &UpdatePqcPolicyRequest,
) -> Result<PqcPolicyDto, ApiClientError> {
    request_json("PUT", "/api/v1/settings/pqc", to_val(req)).await
}
