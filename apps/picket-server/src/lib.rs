//! Picket All-in-One Control Plane, WebSocket/SFTP Gateway, and Native SSH Proxy Server.

pub mod api;
pub mod error;
pub mod extractors;
pub mod rotation;
pub mod state;
pub mod tls;
pub mod web_assets;
pub mod ws;

use std::net::SocketAddr;

use axum::extract::{DefaultBodyLimit, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use picket_api_types::HealthResponse;
use picket_core::{NodeRole, PicketConfig};
use picket_gateway_ssh::SshGatewayServer;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::{error, info};

pub use state::AppState;

/// Request extension injected by HTTP/HTTPS listeners so auth cookies set `Secure` accurately per transport.
#[derive(Debug, Clone, Copy)]
pub struct RequestIsHttps(pub bool);

/// Build the full Axum HTTP + WebSocket router (REST API, WebSocket SSH/Watch, Streaming SFTP, Health, Embedded Web UI).
pub fn build_router(state: AppState) -> Router {
    let role = state.role;
    let middleware_state = state.clone();
    Router::new()
        .route("/healthz", get(health_handler))
        .route("/api/v1/health", get(health_handler))
        .route(
            "/app/{slug}",
            axum::routing::any(api::web_apps::proxy_web_app_root),
        )
        .route(
            "/app/{slug}/{*path}",
            axum::routing::any(api::web_apps::proxy_web_app_path),
        )
        .nest("/api/v1", api::router())
        .fallback(web_assets::serve_spa)
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            middleware_state,
            api::web_apps::subdomain_app_middleware,
        ))
        .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
        .layer(CorsLayer::very_permissive())
        .layer(TraceLayer::new_for_http())
        .route_layer(axum::Extension(role))
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "picket-server".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        role: state.role.as_str().to_string(),
        status: "ok".to_string(),
        timestamp: Utc::now(),
    })
}

/// Boot the full Picket server (HTTP/HTTPS Control Plane + Multi-Protocol Gateways).
pub async fn run_server(config: PicketConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState::init(&config).await?;
    let tls_configs = tls::load_tls_configs_from_env(&state.x509_ca, &config.public_url).await?;
    let https_tls = tls_configs.as_ref().map(|(h, _)| h.clone());
    let db_tls = tls_configs.as_ref().map(|(_, p)| p.clone());

    // Start multi-protocol gateways (SSH :2222, PostgreSQL :5433, MySQL :3307, Redis :6380) when running as `all` or `gateway`.
    let pg_bind: SocketAddr = std::env::var("PICKET_PG_BIND")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "0.0.0.0:5433".to_string())
        .parse()?;
    let mysql_bind: SocketAddr = std::env::var("PICKET_MYSQL_BIND")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "0.0.0.0:3307".to_string())
        .parse()?;
    let redis_bind: SocketAddr = std::env::var("PICKET_REDIS_BIND")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "0.0.0.0:6380".to_string())
        .parse()?;

    if matches!(config.role, NodeRole::All | NodeRole::Gateway) {
        let ssh_bind = config.ssh_bind;
        let pqc_mode = api::pqc::load_global_pqc_mode(&state).await;
        info!(
            pqc_mode = pqc_mode.as_str(),
            "configured SSH gateway PQC KEX policy"
        );
        let gateway =
            SshGatewayServer::new(state.ssh_gateway_deps()).with_pqc_mode(pqc_mode.as_str());
        tokio::spawn(async move {
            if let Err(err) = gateway.run_on_addr(ssh_bind).await {
                error!(%ssh_bind, error = %err, "native SSH gateway terminated unexpectedly");
            }
        });

        let pg_deps = state.db_gateway_deps_with_tls(db_tls.clone());
        tokio::spawn(async move {
            if let Err(err) = picket_gateway_db::serve_postgres_proxy(pg_bind, pg_deps).await {
                error!(%pg_bind, error = %err, "PostgreSQL proxy gateway terminated unexpectedly");
            }
        });

        let mysql_deps = state.db_gateway_deps_with_tls(db_tls);
        tokio::spawn(async move {
            if let Err(err) = picket_gateway_db::serve_mysql_proxy(mysql_bind, mysql_deps).await {
                error!(%mysql_bind, error = %err, "MySQL proxy gateway terminated unexpectedly");
            }
        });

        let redis_deps = state.db_gateway_deps();
        tokio::spawn(async move {
            if let Err(err) = picket_gateway_db::serve_redis_proxy(redis_bind, redis_deps).await {
                error!(%redis_bind, error = %err, "Redis proxy gateway terminated unexpectedly");
            }
        });
    }

    let app = build_router(state);

    // Optional native pure-Rust HTTPS listener (`PICKET_HTTPS_BIND`, e.g. `0.0.0.0:9443`)
    if let Some(https_cfg) = https_tls {
        let https_bind: SocketAddr = std::env::var("PICKET_HTTPS_BIND")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "0.0.0.0:9443".to_string())
            .parse()?;
        let https_listener = TcpListener::bind(https_bind).await?;
        let https_app = app.clone().layer(axum::Extension(RequestIsHttps(true)));
        info!(%https_bind, "picket-server pure-Rust HTTPS (rustls) listening");
        tokio::spawn(async move {
            if let Err(err) =
                tls::serve_https_on_listener(https_listener, https_cfg, https_app).await
            {
                error!(%https_bind, error = %err, "HTTPS listener terminated unexpectedly");
            }
        });
    }

    let http_app = app.layer(axum::Extension(RequestIsHttps(false)));
    let listener = TcpListener::bind(config.http_bind).await?;

    info!(
        role = config.role.as_str(),
        node_id = %config.node_id,
        http_bind = %config.http_bind,
        ssh_bind = %config.ssh_bind,
        %pg_bind,
        %mysql_bind,
        %redis_bind,
        "picket-server listening"
    );

    axum::serve(
        listener,
        http_app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    info!("picket-server shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
