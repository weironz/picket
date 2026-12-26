//! Phase 2 PAM for AI: Controlled MCP infrastructure gateway enforcing sponsor attribution,
//! deterministic Cedar + command risk enforcement, human-in-the-loop write approvals, and NL-to-Cedar drafting.

pub mod nl_cedar;
pub mod rpc;
pub mod token;
pub mod tools;

use picket_api_types::PrincipalType;

/// Marker constant ensuring all MCP sessions execute under `PrincipalType::AiAgent`.
pub const MCP_PRINCIPAL_TYPE: PrincipalType = PrincipalType::AiAgent;

pub use nl_cedar::draft_cedar_policy_from_nl;
pub use rpc::{JsonRpcRequest, handle_json_rpc};
pub use token::{AuthenticatedMcpToken, McpTokenService};
pub use tools::{McpGatewayService, validate_readonly_command};
