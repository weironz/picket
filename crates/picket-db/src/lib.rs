//! PostgreSQL storage layer and zero-Redis primitives (`LISTEN/NOTIFY`, `UNLOGGED` tickets, `SKIP LOCKED` queue).
//!
//! Full SQLx schema migrations and repositories are implemented in Step 2 of the MVP plan.

use picket_core::AppError;

/// PostgreSQL notification channel for cluster-wide control plane signaling.
pub const CONTROL_EVENTS_CHANNEL: &str = "picket_control_events";

/// Storage readiness probe abstraction.
pub trait StorageHealthProbe: Send + Sync {
    fn check_ready(&self) -> Result<(), AppError>;
}
