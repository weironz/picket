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

/// `POST /api/v1/auth/login`
pub async fn login(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    let outcome = state
        .iam
        .login_password(
            &req.username,
            &req.password,
            req.totp_code.as_deref(),
            &client_ip,
            user_agent,
        )
        .await?;

    let mut resp_headers = HeaderMap::new();
    attach_set_cookie(
        &mut resp_headers,
        build_session_cookie_header(
            &outcome.raw_session_token,
            state.cookie_secure,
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
) -> ApiResult<Response> {
    state.iam.revoke_session_by_id(user.session_id).await?;
    let mut headers = HeaderMap::new();
    attach_set_cookie(
        &mut headers,
        build_clear_session_cookie_header(state.cookie_secure),
    );
    Ok((headers, Json(serde_json::json!({ "ok": true }))).into_response())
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

    let mut resp_headers = HeaderMap::new();
    attach_set_cookie(
        &mut resp_headers,
        build_session_cookie_header(&raw_token, state.cookie_secure, SESSION_MAX_AGE_SECS),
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

    let mut resp_headers = HeaderMap::new();
    let cookie =
        build_session_cookie_header(&outcome.raw_session_token, state.cookie_secure, 43200);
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
