use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, Uri, header};
use axum::response::{IntoResponse, Response};
use picket_core::AppError;
use picket_iam::extract_session_token;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, VerifiedUser};
use crate::state::AppState;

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
