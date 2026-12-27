//! WASM-safe shared API DTOs, identity attribution types, and WebSocket binary frame codec.
//!
//! Must remain free of native server runtime dependencies (`tokio`, `sqlx`, `russh`)
//! so `picket-web` compiles cleanly to `wasm32-unknown-unknown`.

pub mod agent;
pub mod asset;
pub mod audit;
pub mod auth;
pub mod governance;
pub mod jit;
pub mod mcp;
pub mod pagination;
pub mod phase7;
pub mod policy;
pub mod session;
pub mod ws_frame;

pub use agent::*;
pub use asset::*;
pub use audit::*;
pub use auth::*;
pub use governance::*;
pub use jit::*;
pub use mcp::*;
pub use pagination::*;
pub use phase7::*;
pub use policy::*;
pub use session::*;
pub use ws_frame::*;
