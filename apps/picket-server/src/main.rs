//! Picket All-in-One Server Binary (`control` + `gateway` + `worker`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use picket_core::PicketConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::error;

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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve) {
        Commands::Serve => {
            init_tracing();
            let config = match PicketConfig::from_env() {
                Ok(cfg) => cfg,
                Err(err) => {
                    error!(error = %err, "failed to load picket-server configuration");
                    return ExitCode::FAILURE;
                }
            };
            match picket_server::run_server(config).await {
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
