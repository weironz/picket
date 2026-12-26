use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "../picket-web/dist"]
struct EmbeddedWebAssets;

/// Serve embedded Dioxus Web UI assets with SPA History Fallback and immutable caching for hashed bundles.
pub async fn serve_spa(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');

    // Never shadow unknown API endpoints with index.html.
    if raw_path == "api" || raw_path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "code": "not_found",
                "error": format!("unknown API route '/{raw_path}'")
            })),
        )
            .into_response();
    }

    // 1. Exact static asset match (WASM, JS, CSS, icons)
    let lookup_path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };
    if let Some(asset) = EmbeddedWebAssets::get(lookup_path) {
        return build_asset_response(lookup_path, asset.data.into_owned());
    }

    // 2. SPA History Fallback (e.g., /workspace, /policies, /audit/sessions/<uuid>) -> index.html
    if let Some(index) = EmbeddedWebAssets::get("index.html") {
        return build_asset_response("index.html", index.data.into_owned());
    }

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Picket Web UI bundle is not embedded yet. Run `just build-web` before building picket-server.",
    )
        .into_response()
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") && path != "index.html" {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn embedded_web_ui_serves_index_and_spa_fallback_and_404_for_unknown_api() {
        // Unknown API route returns JSON 404
        let api_resp = serve_spa("/api/v1/does-not-exist".parse().expect("valid uri")).await;
        assert_eq!(api_resp.status(), StatusCode::NOT_FOUND);

        // When `apps/picket-web/dist/index.html` is built, root and SPA deep link both return 200 HTML
        if EmbeddedWebAssets::get("index.html").is_some() {
            let root = serve_spa("/".parse().expect("valid uri")).await;
            assert_eq!(root.status(), StatusCode::OK);

            let deep_link = serve_spa("/audit/sessions/12345".parse().expect("valid uri")).await;
            assert_eq!(deep_link.status(), StatusCode::OK);
        }
    }
}
