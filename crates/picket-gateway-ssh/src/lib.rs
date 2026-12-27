//! Transparent SSH / SFTP proxy gateway supporting native OpenSSH clients and WebSocket terminal bridges.

pub mod bridge;
pub mod registry;
pub mod router;
pub mod server;
pub mod sftp_tap;
pub mod upstream;

pub use bridge::{
    BridgeClientInput, BridgeClientOutput, BridgeContext, run_interactive_pty_bridge,
};
pub use registry::{ActiveSessionMeta, ActiveSessionRegistry, RegisteredSession};
pub use router::CompoundSshLogin;
pub use server::{SshGatewayDeps, SshGatewayServer, pqc_kex_algorithm_names, pqc_preferred_kex};
pub use sftp_tap::SftpTapInspector;
pub use upstream::UpstreamConnector;
