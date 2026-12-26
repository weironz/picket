//! Multiplexed reverse penetration tunnel (WebSocket Binary + Yamux) for zero-inbound-port VPC/IDC access.

pub mod client_ws;
pub mod protocol;
pub mod registry;
pub mod server_ws;

pub use client_ws::{AgentTunnelClientConfig, run_agent_tunnel_once};
pub use protocol::{
    CidrGuard, ERR_CIDR_NOT_ALLOWED, ERR_DIAL_FAILED, TunnelOpenRequest, TunnelOpenResponse,
};
pub use registry::{AgentTunnelRegistry, TunnelStream};
pub use server_ws::serve_agent_websocket;
