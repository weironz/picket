//! Just-In-Time (JIT) temporary access workflow engine and multi-channel webhook notifications.

pub mod service;
pub mod webhook;

pub use service::JitService;
pub use webhook::{JitWebhookEvent, WebhookNotifier, compute_hmac_sha256_hex};
