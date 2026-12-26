//! Phase 3 opt-in AI governance helpers: deterministic secret scrubber & offline post-session risk analyzer.
//!
//! Security Guardrail: Never invoked on the real-time authorization or command-interception hot path;
//! outbound text always passes through deterministic secret scrubbing (`scrub_sensitive_tokens`) first.

pub mod analyzer;
pub mod scrubber;

pub use analyzer::{LlmConfig, analyze_session_risk};
pub use scrubber::scrub_sensitive_tokens;
