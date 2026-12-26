//! Picket All-in-One Control Plane, WebSocket/SFTP Gateway, and Native SSH Proxy Server.

pub mod api;
pub mod error;
pub mod extractors;
pub mod state;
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

/// Build the full Axum HTTP + WebSocket router (REST API, WebSocket SSH/Watch, Streaming SFTP, Health, Embedded Web UI).
pub fn build_router(state: AppState) -> Router {
    let role = state.role;
    Router::new()
        .route("/healthz", get(health_handler))
        .route("/api/v1/health", get(health_handler))
        .nest("/api/v1", api::router())
        .fallback(web_assets::serve_spa)
        .with_state(state)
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

/// Boot the full Picket server (HTTP Control Plane + optional Native SSH Proxy Gateway).
pub async fn run_server(config: PicketConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState::init(&config).await?;

    // Start the native SSH / SFTP proxy gateway (port 2222) when running as `all` or `gateway`.
    if matches!(config.role, NodeRole::All | NodeRole::Gateway) {
        let ssh_bind = config.ssh_bind;
        let gateway = SshGatewayServer::new(state.ssh_gateway_deps());
        tokio::spawn(async move {
            if let Err(err) = gateway.run_on_addr(ssh_bind).await {
                error!(%ssh_bind, error = %err, "native SSH gateway terminated unexpectedly");
            }
        });
    }

    let app = build_router(state);
    let listener = TcpListener::bind(config.http_bind).await?;

    info!(
        role = config.role.as_str(),
        node_id = %config.node_id,
        http_bind = %config.http_bind,
        ssh_bind = %config.ssh_bind,
        "picket-server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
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
