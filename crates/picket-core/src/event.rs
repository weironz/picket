use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::AppError;

/// Cluster-wide control events broadcast over PostgreSQL `LISTEN / NOTIFY`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ControlEvent {
    KillSession {
        session_id: Uuid,
        reason: String,
    },
    ReloadPolicies {
        version: i64,
    },
    ReloadCommandRules,
    CommandApprovalDecided {
        approval_id: Uuid,
        approved: bool,
        decided_by: String,
        note: String,
    },
}

/// Abstract cluster control event bus (default production impl: PostgreSQL `LISTEN / NOTIFY`).
#[async_trait]
pub trait ControlEventBus: Send + Sync {
    async fn publish(&self, event: &ControlEvent) -> Result<(), AppError>;
    fn subscribe(&self) -> broadcast::Receiver<ControlEvent>;
}

/// Pure in-memory `ControlEventBus` suitable for unit tests and single-node operation without PG.
#[derive(Debug, Clone)]
pub struct InMemoryEventBus {
    tx: broadcast::Sender<ControlEvent>,
}

impl InMemoryEventBus {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }
}

#[async_trait]
impl ControlEventBus for InMemoryEventBus {
    async fn publish(&self, event: &ControlEvent) -> Result<(), AppError> {
        let _ = self.tx.send(event.clone());
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.tx.subscribe()
    }
}
