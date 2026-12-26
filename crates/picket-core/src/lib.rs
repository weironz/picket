//! Core domain models, configuration, unified error hierarchy, and zeroized secret primitives.

pub mod config;
pub mod error;
pub mod event;
pub mod id;
pub mod security;

pub use config::{NodeRole, OidcConfig, PicketConfig, StorageBackendConfig};
pub use error::AppError;
pub use event::{ControlEvent, ControlEventBus, InMemoryEventBus};
pub use id::new_id_v7;
pub use security::{MasterKey, PlainSecret};
