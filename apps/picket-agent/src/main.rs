//! Picket Zero-Trust Edge Agent & Subnet Connector (Phase 2 implementation).

use clap::Parser;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "picket-agent",
    version,
    about = "Picket Zero-Trust Reverse Tunnel Agent"
)]
struct AgentCli {
    /// Upstream Picket Gateway URL (QUIC / HTTPS ALPN)
    #[arg(
        long,
        env = "PICKET_GATEWAY_URL",
        default_value = "https://localhost:8443"
    )]
    gateway_url: String,
}

fn main() {
    let cli = AgentCli::parse();
    tracing_subscriber::fmt::init();
    info!(
        gateway_url = %cli.gateway_url,
        version = env!("CARGO_PKG_VERSION"),
        "picket-agent skeleton initialized (QUIC/Yamux reverse tunnel scheduled for Phase 2)"
    );
}
