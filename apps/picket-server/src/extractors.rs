use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRef, FromRequestParts};
use axum::http::request::Parts;
use picket_core::AppError;
use picket_iam::{AuthenticatedPrincipal, extract_client_ip, extract_session_token};
use picket_policy::EvalPrincipal;

use crate::error::ApiError;
use crate::state::AppState;

/// Authenticated user extractor (allows pre-MFA session so user can complete `/auth/totp/verify`).
#[derive(Debug, Clone)]
pub struct CurrentUser(pub AuthenticatedPrincipal);

/// Authenticated user who has satisfied MFA (if TOTP is enabled on their account).
#[derive(Debug, Clone)]
pub struct VerifiedUser(pub AuthenticatedPrincipal);

/// Authenticated platform administrator (`role == admin` and MFA verified).
#[derive(Debug, Clone)]
pub struct AdminUser(pub AuthenticatedPrincipal);

/// Authenticated auditor or administrator (`role in {admin, auditor}` and MFA verified).
#[derive(Debug, Clone)]
pub struct AuditorUser(pub AuthenticatedPrincipal);

/// Best-effort client IP extracted from `X-Forwarded-For` or TCP peer address.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let fallback = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or_else(|| "127.0.0.1".to_string(), |ci| ci.0.ip().to_string());
        Ok(Self(extract_client_ip(&parts.headers, &fallback)))
    }
}

impl<S> FromRequestParts<S> for CurrentUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        let token = extract_session_token(&parts.headers).ok_or_else(|| {
            ApiError(AppError::Unauthorized("missing session credentials".into()))
        })?;
        let principal = app_state
            .iam
            .authenticate_session_token(&token)
            .await
            .map_err(ApiError)?;
        Ok(Self(principal))
    }
}

impl<S> FromRequestParts<S> for VerifiedUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let CurrentUser(principal) = CurrentUser::from_request_parts(parts, state).await?;
        if principal.totp_enabled && !principal.mfa_verified {
            return Err(ApiError(AppError::MfaRequired));
        }
        Ok(Self(principal))
    }
}

impl<S> FromRequestParts<S> for AdminUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let VerifiedUser(principal) = VerifiedUser::from_request_parts(parts, state).await?;
        if !principal.is_admin() {
            return Err(ApiError(AppError::Forbidden(
                "administrator role required".into(),
            )));
        }
        Ok(Self(principal))
    }
}

impl<S> FromRequestParts<S> for AuditorUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let VerifiedUser(principal) = VerifiedUser::from_request_parts(parts, state).await?;
        if !principal.is_auditor_or_admin() {
            return Err(ApiError(AppError::Forbidden(
                "auditor or administrator role required".into(),
            )));
        }
        Ok(Self(principal))
    }
}

#[must_use]
pub fn to_eval_principal(p: &AuthenticatedPrincipal) -> EvalPrincipal {
    EvalPrincipal {
        id: p.id,
        username: p.username.clone(),
        principal_type: p.principal_type.as_str().to_string(),
        role: p.role.as_str().to_string(),
        groups: p.groups.clone(),
    }
}
