//! Picket All-in-One Server Binary (`control` + `gateway` + `worker`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use clap::{Parser, Subcommand};
use picket_api_types::HealthResponse;
use picket_core::{NodeRole, PicketConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(
    name = "picket-server",
    version,
    about = "Picket Pure-Rust Zero-Trust PAM Server"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the Picket server according to PICKET_ROLE (default: all)
    Serve,
    /// Probe the local HTTP health endpoint (used by Docker / container healthchecks)
    Healthcheck,
}

#[derive(Debug)]
struct ServerState {
    role: NodeRole,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve) {
        Commands::Serve => {
            init_tracing();
            match run_server().await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    error!(error = %err, "picket-server terminated with fatal error");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Healthcheck => match run_healthcheck().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("healthcheck failed: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,picket=debug"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let config = PicketConfig::from_env()?;
    let state = Arc::new(ServerState { role: config.role });

    let app = build_router(state);
    let listener = TcpListener::bind(config.http_bind).await?;

    info!(
        role = config.role.as_str(),
        http_bind = %config.http_bind,
        ssh_bind = %config.ssh_bind,
        db_configured = config.database_url.is_some(),
        master_key_loaded = config.master_key.is_some(),
        "picket-server started"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("picket-server shut down cleanly");
    Ok(())
}

fn build_router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/healthz", get(health_handler))
        .route("/api/v1/health", get(health_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<Arc<ServerState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "picket-server".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        role: state.role.as_str().to_string(),
        status: "ok".to_string(),
        timestamp: Utc::now(),
    })
}

async fn run_healthcheck() -> Result<(), Box<dyn std::error::Error>> {
    let config = PicketConfig::from_env()?;
    let target_ip = if config.http_bind.ip().is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        config.http_bind.ip()
    };
    let addr = SocketAddr::new(target_ip, config.http_bind.port());

    let mut stream =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await??;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;

    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await??;
    let head = std::str::from_utf8(&buf[..n]).unwrap_or_default();
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        Err(format!("unexpected status response from {addr}: {head}").into())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn healthz_endpoint_responds_ok() {
        let state = Arc::new(ServerState {
            role: NodeRole::All,
        });
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral port should bind");
        let addr = listener.local_addr().expect("local addr available");

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to test server");
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write healthz request");

        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read healthz response");
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains("\"service\":\"picket-server\""));

        handle.abort();
    }
}
