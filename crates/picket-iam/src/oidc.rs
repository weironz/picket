use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use picket_core::{AppError, OidcConfig, new_id_v7};
use picket_db::{PicketRepo, UserRow};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Deserialize)]
struct DiscoveryDocument {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct UserInfoResponse {
    sub: String,
    preferred_username: Option<String>,
    email: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingPkceState {
    code_verifier: String,
    expires_at: DateTime<Utc>,
}

/// Standards-compliant OIDC Authorization Code + PKCE (S256) client with JIT user provisioning.
#[derive(Clone)]
pub struct OidcClient {
    config: OidcConfig,
    http: reqwest::Client,
    discovery: Arc<RwLock<Option<DiscoveryDocument>>>,
    pending_states: Arc<RwLock<HashMap<String, PendingPkceState>>>,
}

impl OidcClient {
    pub fn new(config: OidcConfig) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build OIDC HTTP client: {e}")))?;

        Ok(Self {
            config,
            http,
            discovery: Arc::new(RwLock::new(None)),
            pending_states: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    async fn discover(&self) -> Result<DiscoveryDocument, AppError> {
        if let Some(doc) = self.discovery.read().await.clone() {
            return Ok(doc);
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer_url.trim_end_matches('/')
        );
        let doc = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AppError::Unauthorized(format!("OIDC discovery request failed: {e}")))?
            .error_for_status()
            .map_err(|e| AppError::Unauthorized(format!("OIDC discovery returned error: {e}")))?
            .json::<DiscoveryDocument>()
            .await
            .map_err(|e| AppError::Unauthorized(format!("invalid OIDC discovery JSON: {e}")))?;

        *self.discovery.write().await = Some(doc.clone());
        Ok(doc)
    }

    /// Generate an OIDC Authorization URL with S256 PKCE challenge and CSRF state.
    pub async fn begin_login(&self) -> Result<String, AppError> {
        let doc = self.discover().await?;
        let mut state_bytes = [0u8; 24];
        let mut verifier_bytes = [0u8; 32];
        rand::fill(&mut state_bytes);
        rand::fill(&mut verifier_bytes);

        let state = URL_SAFE_NO_PAD.encode(state_bytes);
        let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

        {
            let mut map = self.pending_states.write().await;
            let now = Utc::now();
            map.retain(|_, v| v.expires_at > now);
            map.insert(
                state.clone(),
                PendingPkceState {
                    code_verifier,
                    expires_at: now + Duration::minutes(10),
                },
            );
        }

        let mut auth_url = reqwest::Url::parse(&doc.authorization_endpoint)
            .map_err(|e| AppError::Config(format!("invalid OIDC authorization_endpoint: {e}")))?;
        auth_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_url)
            .append_pair("scope", "openid profile email")
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(auth_url.to_string())
    }

    /// Exchange callback authorization code + PKCE verifier and JIT-provision or resolve the local user.
    pub async fn finish_login(
        &self,
        repo: &PicketRepo,
        code: &str,
        state: &str,
    ) -> Result<UserRow, AppError> {
        self.finish_login_with_options(repo, code, state, "member", true)
            .await
    }

    /// Exchange callback authorization code + PKCE verifier with explicit `default_role` and `auto_provision` policy.
    pub async fn finish_login_with_options(
        &self,
        repo: &PicketRepo,
        code: &str,
        state: &str,
        default_role: &str,
        auto_provision: bool,
    ) -> Result<UserRow, AppError> {
        let pending = {
            let mut map = self.pending_states.write().await;
            map.remove(state)
        }
        .filter(|p| p.expires_at > Utc::now())
        .ok_or_else(|| AppError::Unauthorized("invalid or expired OIDC state".into()))?;

        let doc = self.discover().await?;
        let token_res = self
            .http
            .post(&doc.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.config.redirect_url.as_str()),
                ("client_id", self.config.client_id.as_str()),
                ("client_secret", self.config.client_secret.as_str()),
                ("code_verifier", pending.code_verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| AppError::Unauthorized(format!("OIDC token exchange failed: {e}")))?
            .error_for_status()
            .map_err(|e| AppError::Unauthorized(format!("OIDC token endpoint rejected code: {e}")))?
            .json::<TokenResponse>()
            .await
            .map_err(|e| AppError::Unauthorized(format!("invalid OIDC token JSON: {e}")))?;

        let userinfo_url = doc.userinfo_endpoint.ok_or_else(|| {
            AppError::Config("OIDC provider discovery missing userinfo_endpoint".into())
        })?;
        let info = self
            .http
            .get(&userinfo_url)
            .bearer_auth(&token_res.access_token)
            .send()
            .await
            .map_err(|e| AppError::Unauthorized(format!("OIDC userinfo request failed: {e}")))?
            .error_for_status()
            .map_err(|e| AppError::Unauthorized(format!("OIDC userinfo returned error: {e}")))?
            .json::<UserInfoResponse>()
            .await
            .map_err(|e| AppError::Unauthorized(format!("invalid OIDC userinfo JSON: {e}")))?;

        if let Some(existing) =
            sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE oidc_subject = $1")
                .bind(&info.sub)
                .fetch_optional(repo.pool())
                .await
                .map_err(|e| AppError::Storage(format!("failed to query OIDC user: {e}")))?
        {
            if existing.status != "active" {
                return Err(AppError::Forbidden("user account is disabled".into()));
            }
            return Ok(existing);
        }

        // Link existing user by email if present.
        if let Some(ref email) = info.email
            && let Some(existing) =
                sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE email = $1 LIMIT 1")
                    .bind(email)
                    .fetch_optional(repo.pool())
                    .await
                    .map_err(|e| AppError::Storage(format!("failed to query user by email: {e}")))?
        {
            if existing.status != "active" {
                return Err(AppError::Forbidden("user account is disabled".into()));
            }
            let linked = sqlx::query_as::<_, UserRow>(
                "UPDATE users SET oidc_subject = $1 WHERE id = $2 RETURNING *",
            )
            .bind(&info.sub)
            .bind(existing.id)
            .fetch_one(repo.pool())
            .await
            .map_err(|e| AppError::Storage(format!("failed to link OIDC subject: {e}")))?;
            return Ok(linked);
        }

        if !auto_provision {
            return Err(AppError::Forbidden(
                "SSO user is not pre-provisioned and auto_provision is disabled".into(),
            ));
        }

        let username = info
            .preferred_username
            .or_else(|| {
                info.email
                    .as_deref()
                    .and_then(|e| e.split('@').next())
                    .map(String::from)
            })
            .unwrap_or_else(|| format!("oidc_{}", &info.sub[..info.sub.len().min(12)]));

        let role = match default_role {
            "admin" | "auditor" | "member" => default_role,
            _ => "member",
        };

        let user_id = new_id_v7();
        let row = sqlx::query_as::<_, UserRow>(
            "INSERT INTO users (id, username, email, principal_type, oidc_subject, status, role) \
             VALUES ($1, $2, $3, 'human', $4, 'active', $5) \
             RETURNING *",
        )
        .bind(user_id)
        .bind(&username)
        .bind(&info.email)
        .bind(&info.sub)
        .bind(role)
        .fetch_one(repo.pool())
        .await
        .map_err(|e| AppError::Storage(format!("failed to JIT-provision OIDC user: {e}")))?;

        Ok(row)
    }
}
