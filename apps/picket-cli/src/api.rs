use std::time::Duration;

use picket_api_types::{
    AccessRequestDto, AgentDto, AssetDto, CreateAccessRequestPayload, K8sClientCertResponse,
    LoginRequest, LoginResponse, WebAppDto,
};
use picket_core::AppError;
use reqwest::header::SET_COOKIE;

use crate::config::CliSessionConfig;

/// Lightweight pure-Rust HTTP client for Picket Control Plane REST APIs.
#[derive(Clone)]
pub struct PicketCliClient {
    server_url: String,
    session_cookie: Option<String>,
    http: reqwest::Client,
}

impl PicketCliClient {
    pub fn new(server_url: &str, session_cookie: Option<String>) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            server_url: server_url.trim().trim_end_matches('/').to_owned(),
            session_cookie,
            http,
        })
    }

    pub fn from_session(cfg: &CliSessionConfig) -> Result<Self, AppError> {
        Self::new(&cfg.server_url, Some(cfg.session_cookie.clone()))
    }

    pub async fn login(
        &self,
        username: &str,
        password: &str,
        totp_code: Option<String>,
    ) -> Result<(LoginResponse, String), AppError> {
        let url = format!("{}/api/v1/auth/login", self.server_url);
        let resp = self
            .http
            .post(&url)
            .json(&LoginRequest {
                username: username.to_owned(),
                password: password.to_owned(),
                totp_code,
            })
            .send()
            .await
            .map_err(|e| AppError::Protocol(format!("failed to reach '{url}': {e}")))?;

        let status = resp.status();
        let mut cookie_pair = None;
        for val in resp.headers().get_all(SET_COOKIE) {
            if let Ok(s) = val.to_str()
                && let Some(first_part) = s.split(';').next()
                && first_part.trim().starts_with("picket_session=")
            {
                cookie_pair = Some(first_part.trim().to_owned());
            }
        }

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Unauthorized(format!(
                "login failed ({status}): {body}"
            )));
        }

        let login_resp: LoginResponse = resp
            .json()
            .await
            .map_err(|e| AppError::Protocol(format!("invalid login JSON: {e}")))?;
        let cookie = cookie_pair.ok_or_else(|| {
            AppError::Protocol("server did not return picket_session cookie".into())
        })?;
        Ok((login_resp, cookie))
    }

    pub async fn me(&self) -> Result<LoginResponse, AppError> {
        self.get_json("/api/v1/auth/me").await
    }

    pub async fn list_assets(&self) -> Result<Vec<AssetDto>, AppError> {
        self.get_json("/api/v1/assets").await
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentDto>, AppError> {
        self.get_json("/api/v1/agents").await
    }

    pub async fn create_jit_request(
        &self,
        req: &CreateAccessRequestPayload,
    ) -> Result<AccessRequestDto, AppError> {
        self.post_json("/api/v1/jit/requests", req).await
    }

    pub async fn list_jit_requests(&self) -> Result<Vec<AccessRequestDto>, AppError> {
        self.get_json("/api/v1/jit/requests").await
    }

    pub async fn issue_ssh_cert(
        &self,
        req: &picket_api_types::IssueSshCertRequest,
    ) -> Result<picket_api_types::IssueSshCertResponse, AppError> {
        self.post_json("/api/v1/auth/ssh-cert", req).await
    }

    pub async fn fetch_kubeconfig(&self, asset_id: uuid::Uuid) -> Result<String, AppError> {
        let url = format!("{}/api/v1/k8s/{asset_id}/kubeconfig", self.server_url);
        let mut req = self.http.get(&url);
        if let Some(ref cookie) = self.session_cookie {
            req = req.header("cookie", cookie);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Protocol(format!("GET {url} failed: {e}")))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| AppError::Protocol(format!("read kubeconfig failed: {e}")))?;
        if !status.is_success() {
            return Err(map_http_error(
                "GET",
                &format!("/api/v1/k8s/{asset_id}/kubeconfig"),
                status,
                &text,
            ));
        }
        Ok(text)
    }

    pub async fn issue_k8s_client_cert(
        &self,
        asset_id: uuid::Uuid,
        ttl_secs: Option<u64>,
    ) -> Result<K8sClientCertResponse, AppError> {
        let path = format!("/api/v1/k8s/{asset_id}/client-cert");
        let url = format!("{}{path}", self.server_url);
        let mut req = self.http.post(&url);
        if let Some(ttl) = ttl_secs {
            req = req.json(&serde_json::json!({ "ttl_secs": ttl }));
        }
        if let Some(ref cookie) = self.session_cookie {
            req = req.header("cookie", cookie);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Protocol(format!("POST {url} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(map_http_error("POST", &path, status, &text));
        }
        resp.json()
            .await
            .map_err(|e| AppError::Protocol(format!("invalid JSON from {path}: {e}")))
    }

    pub async fn list_web_apps(&self) -> Result<Vec<WebAppDto>, AppError> {
        self.get_json("/api/v1/web-apps").await
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, AppError> {
        let url = format!("{}{path}", self.server_url);
        let mut req = self.http.get(&url);
        if let Some(ref cookie) = self.session_cookie {
            req = req.header("cookie", cookie);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Protocol(format!("GET {url} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Protocol(format!(
                "GET {path} -> {status}: {body}"
            )));
        }
        resp.json()
            .await
            .map_err(|e| AppError::Protocol(format!("invalid JSON from {path}: {e}")))
    }

    async fn post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, AppError> {
        let url = format!("{}{path}", self.server_url);
        let mut req = self.http.post(&url).json(body);
        if let Some(ref cookie) = self.session_cookie {
            req = req.header("cookie", cookie);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Protocol(format!("POST {url} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(AppError::Protocol(format!(
                "POST {path} -> {status}: {text}"
            )));
        }
        resp.json()
            .await
            .map_err(|e| AppError::Protocol(format!("invalid JSON from {path}: {e}")))
    }
}

fn map_http_error(method: &str, path: &str, status: reqwest::StatusCode, body: &str) -> AppError {
    let msg = format!("{method} {path} -> {status}: {body}");
    match status {
        reqwest::StatusCode::UNAUTHORIZED => AppError::Unauthorized(msg),
        reqwest::StatusCode::FORBIDDEN => AppError::Forbidden(msg),
        reqwest::StatusCode::NOT_FOUND => AppError::NotFound(msg),
        reqwest::StatusCode::BAD_REQUEST => AppError::BadRequest(msg),
        _ => AppError::Protocol(msg),
    }
}
