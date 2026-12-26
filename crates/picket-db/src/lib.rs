//! PostgreSQL storage layer and zero-Redis primitives (`LISTEN/NOTIFY`, `UNLOGGED` tickets, `SKIP LOCKED` queue).

pub mod event_bus;
pub mod job_queue;
pub mod partition_mgr;
pub mod pool;
pub mod repos;
pub mod ticket_store;

pub use event_bus::{CONTROL_EVENTS_CHANNEL, PgControlEventBus};
pub use job_queue::{BackgroundJob, PgJobQueue};
pub use partition_mgr::ensure_upcoming_partitions;
pub use pool::{connect_pool, ping, run_migrations};
pub use repos::*;
pub use sqlx::PgPool;
pub use ticket_store::{ConsumedTicket, IssuedTicket, PgTicketStore};
