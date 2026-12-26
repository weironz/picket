//! Phase 2 PAM for AI: Controlled MCP infrastructure gateway enforcing sponsor attribution and human-in-the-loop approval.

use picket_api_types::PrincipalType;

/// Marker constant ensuring all MCP sessions execute under `PrincipalType::AiAgent`.
pub const MCP_PRINCIPAL_TYPE: PrincipalType = PrincipalType::AiAgent;
