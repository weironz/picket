use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use picket_api_types::{
    LoginRequest, LoginResponse, SshCaPublicKeyResponse, TotpSetupResponse, UserDto,
    VerifyTotpRequest,
};
use picket_core::AppError;
use picket_iam::{
    attach_set_cookie, build_clear_session_cookie_header, build_session_cookie_header,
};
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, CurrentUser, VerifiedUser};
use crate::state::AppState;

const SESSION_MAX_AGE_SECS: i64 = 12 * 3600;

fn should_set_secure_cookie(
    state: &AppState,
    headers: &HeaderMap,
    req_https: Option<axum::Extension<crate::RequestIsHttps>>,
) -> bool {
    if let Some(axum::Extension(crate::RequestIsHttps(is_https))) = req_https {
        if is_https {
            return true;
        }
        return headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|p| p.eq_ignore_ascii_case("https"));
    }
    state.cookie_secure
}

/// `POST /api/v1/auth/login`
pub async fn login(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    req_https: Option<axum::Extension<crate::RequestIsHttps>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    let outcome = match state
        .iam
        .login_password(
            &req.username,
            &req.password,
            req.totp_code.as_deref(),
            &client_ip,
            user_agent,
        )
        .await
    {
        Ok(o) => o,
        Err(local_err) => {
            if let Some(ldap_user) =
                crate::api::ldap::try_ldap_login_fallback(&state, &req.username, &req.password)
                    .await
            {
                let mfa_required = ldap_user.totp_enabled;
                let (raw_session_token, expires_at) = state
                    .iam
                    .create_web_session(ldap_user.id, !mfa_required, &client_ip, user_agent)
                    .await?;
                let user = state.iam.user_row_to_dto(&ldap_user).await?;
                picket_iam::LoginOutcome {
                    user,
                    raw_session_token,
                    expires_at,
                    mfa_required,
                }
            } else {
                return Err(ApiError(local_err));
            }
        }
    };

    let secure_cookie = should_set_secure_cookie(&state, &headers, req_https);
    let mut resp_headers = HeaderMap::new();
    attach_set_cookie(
        &mut resp_headers,
        build_session_cookie_header(
            &outcome.raw_session_token,
            secure_cookie,
            SESSION_MAX_AGE_SECS,
        ),
    );

    let body = LoginResponse {
        authenticated: !outcome.mfa_required,
        mfa_required: outcome.mfa_required,
        user: Some(outcome.user),
        oidc_enabled: state.oidc.is_some(),
    };
    Ok((resp_headers, Json(body)).into_response())
}

/// `POST /api/v1/auth/logout`
pub async fn logout(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    req_https: Option<axum::Extension<crate::RequestIsHttps>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    state.iam.revoke_session_by_id(user.session_id).await?;
    let secure_cookie = should_set_secure_cookie(&state, &headers, req_https);
    let mut resp_headers = HeaderMap::new();
    attach_set_cookie(
        &mut resp_headers,
        build_clear_session_cookie_header(secure_cookie),
    );
    Ok((resp_headers, Json(serde_json::json!({ "ok": true }))).into_response())
}

/// `GET /api/v1/auth/me`
pub async fn me(
    State(state): State<AppState>,
    CurrentUser(principal): CurrentUser,
) -> ApiResult<Json<LoginResponse>> {
    let user_row = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::NotFound("user not found".into())))?;
    let dto: UserDto = state.iam.user_row_to_dto(&user_row).await?;
    let mfa_required = principal.totp_enabled && !principal.mfa_verified;
    Ok(Json(LoginResponse {
        authenticated: !mfa_required,
        mfa_required,
        user: Some(dto),
        oidc_enabled: state.oidc.is_some(),
    }))
}

/// `POST /api/v1/auth/totp/setup`
pub async fn totp_setup(
    State(state): State<AppState>,
    CurrentUser(principal): CurrentUser,
) -> ApiResult<Json<TotpSetupResponse>> {
    let setup = state
        .iam
        .begin_totp_setup(principal.id, &principal.username)
        .await?;
    Ok(Json(setup))
}

/// `POST /api/v1/auth/totp/verify`
pub async fn totp_verify(
    State(state): State<AppState>,
    CurrentUser(principal): CurrentUser,
    Json(req): Json<VerifyTotpRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    state.iam.verify_session_mfa(&principal, &req.code).await?;
    Ok(Json(serde_json::json!({ "verified": true })))
}

/// `GET /api/v1/auth/oidc/login`
pub async fn oidc_login(State(state): State<AppState>) -> ApiResult<Redirect> {
    let oidc = state
        .oidc
        .as_ref()
        .ok_or_else(|| ApiError(AppError::BadRequest("OIDC SSO is not configured".into())))?;
    let url = oidc.begin_login().await?;
    Ok(Redirect::temporary(&url))
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}

/// `GET /api/v1/auth/oidc/callback`
pub async fn oidc_callback(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    req_https: Option<axum::Extension<crate::RequestIsHttps>>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> ApiResult<Response> {
    let oidc = state
        .oidc
        .as_ref()
        .ok_or_else(|| ApiError(AppError::BadRequest("OIDC SSO is not configured".into())))?;
    let user = oidc
        .finish_login(&state.repo, &query.code, &query.state)
        .await?;

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("oidc-callback");
    let (raw_token, _) = state
        .iam
        .create_web_session(user.id, !user.totp_enabled, &client_ip, user_agent)
        .await?;

    let secure_cookie = should_set_secure_cookie(&state, &headers, req_https);
    let mut resp_headers = HeaderMap::new();
    attach_set_cookie(
        &mut resp_headers,
        build_session_cookie_header(&raw_token, secure_cookie, SESSION_MAX_AGE_SECS),
    );
    Ok((resp_headers, Redirect::temporary("/workspace")).into_response())
}

/// `GET /api/v1/ca/ssh-user`
pub async fn get_ssh_user_ca(
    State(state): State<AppState>,
    VerifiedUser(_user): VerifiedUser,
) -> ApiResult<Json<SshCaPublicKeyResponse>> {
    let public_key = state.ssh_ca.user_ca_public_key().await;
    let install_command = format!(
        "sudo mkdir -p /etc/ssh && echo '{public_key}' | sudo tee /etc/ssh/picket_user_ca.pub >/dev/null && \
         (grep -q '^TrustedUserCAKeys' /etc/ssh/sshd_config || echo 'TrustedUserCAKeys /etc/ssh/picket_user_ca.pub' | sudo tee -a /etc/ssh/sshd_config >/dev/null) && \
         sudo systemctl reload sshd || sudo systemctl reload ssh"
    );
    Ok(Json(SshCaPublicKeyResponse {
        ca_type: "ssh_user".to_string(),
        public_key,
        install_command,
    }))
}

/// `POST /api/v1/auth/passkey/register/start`
pub async fn passkey_register_start(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
) -> ApiResult<Json<picket_api_types::PasskeyRegisterStartResponse>> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let resp = state.passkeys.begin_register(&user).await?;
    Ok(Json(resp))
}

/// `POST /api/v1/auth/passkey/register/finish`
pub async fn passkey_register_finish(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<picket_api_types::PasskeyRegisterFinishRequest>,
) -> ApiResult<Json<picket_api_types::PasskeyCredentialDto>> {
    let user = state
        .repo
        .find_user_by_id(principal.id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("user not found".into())))?;
    let dto = state
        .passkeys
        .finish_register(&user, &req, &client_ip)
        .await?;
    Ok(Json(dto))
}

/// `POST /api/v1/auth/passkey/login/start`
pub async fn passkey_login_start(
    State(state): State<AppState>,
    payload: Option<Json<picket_api_types::PasskeyLoginStartRequest>>,
) -> ApiResult<Json<picket_api_types::PasskeyLoginStartResponse>> {
    let username = payload.and_then(|p| p.0.username);
    let resp = state.passkeys.begin_login(username.as_deref()).await?;
    Ok(Json(resp))
}

/// `POST /api/v1/auth/passkey/login/finish`
pub async fn passkey_login_finish(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    req_https: Option<axum::Extension<crate::RequestIsHttps>>,
    headers: HeaderMap,
    Json(req): Json<picket_api_types::PasskeyLoginFinishRequest>,
) -> ApiResult<impl IntoResponse> {
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let outcome = state
        .passkeys
        .finish_login(&state.iam, &req, &client_ip, &user_agent)
        .await?;

    let secure_cookie = should_set_secure_cookie(&state, &headers, req_https);
    let mut resp_headers = HeaderMap::new();
    let cookie = build_session_cookie_header(&outcome.raw_session_token, secure_cookie, 43200);
    attach_set_cookie(&mut resp_headers, cookie);

    Ok((
        resp_headers,
        Json(LoginResponse {
            authenticated: true,
            mfa_required: false,
            user: Some(outcome.user),
            oidc_enabled: state.oidc.is_some(),
        }),
    ))
}

/// `GET /api/v1/auth/passkeys`
pub async fn list_passkeys(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
) -> ApiResult<Json<Vec<picket_api_types::PasskeyCredentialDto>>> {
    let list = state.passkeys.list_credentials(principal.id).await?;
    Ok(Json(list))
}

/// `DELETE /api/v1/auth/passkeys/{id}`
pub async fn delete_passkey(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> ApiResult<axum::http::StatusCode> {
    state.passkeys.delete_credential(principal.id, id).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// `GET /api/v1/ca/root-cert` — download Picket's internal X.509 Root CA certificate (PEM) for browser/OS HTTPS & PG TLS trust.
pub async fn get_root_ca_cert(State(state): State<AppState>) -> impl IntoResponse {
    let pem = state.x509_ca.root_ca_cert_pem().await;
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/x-pem-file; charset=utf-8",
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"picket-root-ca.crt\"",
            ),
        ],
        pem,
    )
}

/// `POST /api/v1/auth/ssh-cert` — mint a short-lived client OpenSSH User Certificate (`tsh login` parity).
pub async fn issue_client_ssh_cert(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<picket_api_types::IssueSshCertRequest>,
) -> ApiResult<Json<picket_api_types::IssueSshCertResponse>> {
    let ttl_secs = req.ttl_secs.unwrap_or(8 * 3600).clamp(60, 86_400);
    let issued = state
        .ssh_ca
        .issue_client_ssh_cert(&req.public_key, &principal.username, principal.id, ttl_secs)
        .await?;

    let valid_after = chrono::DateTime::<chrono::Utc>::from_timestamp(
        i64::try_from(issued.valid_after_unix).unwrap_or(0),
        0,
    )
    .unwrap_or_else(chrono::Utc::now);
    let valid_before = chrono::DateTime::<chrono::Utc>::from_timestamp(
        i64::try_from(issued.valid_before_unix).unwrap_or(0),
        0,
    )
    .unwrap_or_else(chrono::Utc::now);

    let _ = state
        .repo
        .insert_audit_event(picket_db::NewAuditEvent {
            actor_id: Some(principal.id),
            event_type: "auth.ssh_cert.issue",
            target_type: "user",
            target_id: Some(&principal.username),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "key_id": issued.key_id,
                "ttl_secs": ttl_secs,
                "valid_before": valid_before,
            }),
        })
        .await;

    Ok(Json(picket_api_types::IssueSshCertResponse {
        certificate: issued.certificate_openssh,
        principal: issued.principal,
        key_id: issued.key_id,
        valid_after,
        valid_before,
        ca_public_key: issued.ca_public_key,
    }))
}

#[derive(Debug, sqlx::FromRow)]
struct SsoProviderSecretRow {
    id: uuid::Uuid,
    name: String,
    issuer_url: String,
    client_id: String,
    dek_id: uuid::Uuid,
    encrypted_client_secret: Vec<u8>,
    nonce: Vec<u8>,
    redirect_url: String,
    default_role: String,
    auto_provision: bool,
    is_enabled: bool,
}

async fn load_or_build_oidc_client(
    state: &AppState,
    provider_id: uuid::Uuid,
) -> Result<(picket_iam::OidcClient, String, bool, String), ApiError> {
    let row = sqlx::query_as::<_, SsoProviderSecretRow>(
        "SELECT id, name, issuer_url, client_id, dek_id, \
                encrypted_client_secret, nonce, redirect_url, default_role, \
                auto_provision, is_enabled \
         FROM sso_providers WHERE id = $1",
    )
    .bind(provider_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("query sso provider failed: {e}"))))?
    .ok_or_else(|| ApiError(AppError::NotFound("SSO provider not found".into())))?;

    if !row.is_enabled {
        return Err(ApiError(AppError::Forbidden(
            "SSO provider is disabled".into(),
        )));
    }

    if let Some(cached) = state.oidc_providers.get(&provider_id) {
        return Ok((
            cached.clone(),
            row.default_role,
            row.auto_provision,
            row.name,
        ));
    }

    let aad = format!("sso_provider:{}", row.id);
    let secret_bytes = state
        .vault
        .open_bytes(
            row.dek_id,
            aad.as_bytes(),
            &row.encrypted_client_secret,
            &row.nonce,
        )
        .await?;
    let client_secret = String::from_utf8(secret_bytes)
        .map_err(|e| ApiError(AppError::Crypto(format!("invalid SSO secret UTF-8: {e}"))))?;

    let cfg = picket_core::OidcConfig {
        issuer_url: row.issuer_url,
        client_id: row.client_id,
        client_secret,
        redirect_url: row.redirect_url,
    };
    let client = picket_iam::OidcClient::new(cfg)?;
    state.oidc_providers.insert(provider_id, client.clone());
    Ok((client, row.default_role, row.auto_provision, row.name))
}

/// `GET /api/v1/auth/oidc/providers` — public list of enabled enterprise SSO buttons for the Login page.
pub async fn list_public_sso_providers(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<picket_api_types::PublicSsoProviderDto>>> {
    #[derive(sqlx::FromRow)]
    struct PublicRow {
        id: uuid::Uuid,
        name: String,
        provider_type: String,
    }
    let rows = sqlx::query_as::<_, PublicRow>(
        "SELECT id, name, provider_type FROM sso_providers WHERE is_enabled = TRUE ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AppError::Storage(format!("list public sso providers failed: {e}"))))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| picket_api_types::PublicSsoProviderDto {
                login_url: format!("/api/v1/auth/oidc/login/{}", r.id),
                id: r.id,
                name: r.name,
                provider_type: r.provider_type,
            })
            .collect(),
    ))
}

/// `GET /api/v1/auth/oidc/login/{provider_id}` — initiate PKCE OIDC Authorization Code flow for a DB-configured SSO provider.
pub async fn oidc_provider_login(
    State(state): State<AppState>,
    axum::extract::Path(provider_id): axum::extract::Path<uuid::Uuid>,
) -> ApiResult<Redirect> {
    let (client, _, _, _) = load_or_build_oidc_client(&state, provider_id).await?;
    let url = client.begin_login().await?;
    Ok(Redirect::temporary(&url))
}

/// `GET /api/v1/auth/oidc/callback/{provider_id}` — complete PKCE code exchange, provision/link user, and issue Picket session cookie.
pub async fn oidc_provider_callback(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    req_https: Option<axum::Extension<crate::RequestIsHttps>>,
    headers: HeaderMap,
    axum::extract::Path(provider_id): axum::extract::Path<uuid::Uuid>,
    Query(query): Query<OidcCallbackQuery>,
) -> ApiResult<Response> {
    let (client, default_role, auto_provision, provider_name) =
        load_or_build_oidc_client(&state, provider_id).await?;
    let user = client
        .finish_login_with_options(
            &state.repo,
            &query.code,
            &query.state,
            &default_role,
            auto_provision,
        )
        .await?;

    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("oidc-provider-callback");
    let (raw_token, _) = state
        .iam
        .create_web_session(user.id, true, &client_ip, user_agent)
        .await?;

    let _ = state
        .repo
        .insert_audit_event(picket_db::NewAuditEvent {
            actor_id: Some(user.id),
            event_type: "auth.oidc.login",
            target_type: "sso_provider",
            target_id: Some(&provider_name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "provider_id": provider_id,
                "username": user.username,
            }),
        })
        .await;

    let secure_cookie = should_set_secure_cookie(&state, &headers, req_https);
    let mut resp_headers = HeaderMap::new();
    attach_set_cookie(
        &mut resp_headers,
        build_session_cookie_header(&raw_token, secure_cookie, SESSION_MAX_AGE_SECS),
    );
    Ok((resp_headers, Redirect::temporary("/workspace")).into_response())
}
