//! Terminal command tracking (`vte`), high-risk command interception, and `.cast.zst` session recording.
//!
//! Full stream recorder and `object_store` archival land in Step 6 of the MVP plan.

/// Enforcement action decided by deterministic command risk rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskDisposition {
    Allow,
    AuditHigh,
    Block,
    TerminateSession,
}
