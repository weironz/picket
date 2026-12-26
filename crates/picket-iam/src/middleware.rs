use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};

use crate::session::SESSION_COOKIE_NAME;

/// Extract the `picket_session` token from HTTP `Cookie` or `Authorization: Bearer` headers.
#[must_use]
pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(val) = auth.to_str()
        && let Some(token) = val.strip_prefix("Bearer ")
    {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    let cookie_header = headers.get(COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next())
            && k.trim() == SESSION_COOKIE_NAME
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Build an `HttpOnly; SameSite=Lax; Path=/` Set-Cookie header value (adding `Secure` for HTTPS URLs).
#[must_use]
pub fn build_session_cookie_header(token: &str, secure: bool, max_age_secs: i64) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    let value = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
    );
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Build a clearing Set-Cookie header value for logout.
#[must_use]
pub fn build_clear_session_cookie_header(secure: bool) -> HeaderValue {
    build_session_cookie_header("", secure, 0)
}

/// Helper to insert `Set-Cookie` into a response header map.
pub fn attach_set_cookie(headers: &mut HeaderMap, cookie: HeaderValue) {
    headers.insert(SET_COOKIE, cookie);
}

/// Extract best-effort client IP from `X-Forwarded-For` or fallback string.
#[must_use]
pub fn extract_client_ip(headers: &HeaderMap, fallback: &str) -> String {
    if let Some(val) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = val.split(',').next()
    {
        let trimmed = first.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    fallback.to_string()
}
