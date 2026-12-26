//! AWS Cedar deterministic policy decision point (PDP) and dry-run simulator.
//!
//! Full Cedar schema, `moka` cache, and evaluation engine land in Step 5 of the MVP plan.

/// Deterministic authorization outcome returned by the Cedar policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Allow { matched_policy_ids: Vec<String> },
    Deny { reason: String },
}
