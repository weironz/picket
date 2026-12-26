use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use picket_core::{ControlEvent, ControlEventBus};
use tokio::sync::{broadcast, watch};
use tracing::info;
use uuid::Uuid;

/// Metadata about an active SSH session hosted on this gateway node.
#[derive(Debug, Clone)]
pub struct ActiveSessionMeta {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub asset_id: Uuid,
    pub asset_name: String,
    pub os_username: String,
    pub started_at: DateTime<Utc>,
}

struct ActiveSessionEntry {
    meta: ActiveSessionMeta,
    live_output_tx: broadcast::Sender<Bytes>,
    kill_tx: watch::Sender<Option<String>>,
}

/// Registration guard that exposes live broadcast sender + kill receiver and auto-unregisters on drop.
pub struct RegisteredSession {
    session_id: Uuid,
    registry: ActiveSessionRegistry,
    pub live_output_tx: broadcast::Sender<Bytes>,
    pub kill_rx: watch::Receiver<Option<String>>,
}

impl Drop for RegisteredSession {
    fn drop(&mut self) {
        self.registry.entries.remove(&self.session_id);
    }
}

/// Node-local active session registry wired to `ControlEventBus` for sub-200ms cluster-wide KillSession
/// and zero-overhead read-only Live Watch fan-out.
#[derive(Clone)]
pub struct ActiveSessionRegistry {
    entries: Arc<DashMap<Uuid, ActiveSessionEntry>>,
    bus: Arc<dyn ControlEventBus>,
}

impl ActiveSessionRegistry {
    #[must_use]
    pub fn new(bus: Arc<dyn ControlEventBus>) -> Self {
        let entries: Arc<DashMap<Uuid, ActiveSessionEntry>> = Arc::new(DashMap::new());
        let registry = Self {
            entries: entries.clone(),
            bus: bus.clone(),
        };

        let mut rx = bus.subscribe();
        tokio::spawn(async move {
            while let Ok(event) = rx.recv().await {
                if let ControlEvent::KillSession { session_id, reason } = event
                    && let Some(entry) = entries.get(&session_id)
                {
                    info!(%session_id, %reason, "received cluster KillSession signal; terminating active session");
                    let _ = entry.kill_tx.send(Some(reason));
                }
            }
        });

        registry
    }

    /// Subscribe to cluster-wide `ControlEvent` notifications (e.g. `CommandApprovalDecided`).
    #[must_use]
    pub fn subscribe_control_events(&self) -> broadcast::Receiver<ControlEvent> {
        self.bus.subscribe()
    }

    /// Register a newly established interactive session.
    #[must_use]
    pub fn register(&self, meta: ActiveSessionMeta) -> RegisteredSession {
        let session_id = meta.session_id;
        let (live_output_tx, _) = broadcast::channel(256);
        let (kill_tx, kill_rx) = watch::channel(None);

        self.entries.insert(
            session_id,
            ActiveSessionEntry {
                meta,
                live_output_tx: live_output_tx.clone(),
                kill_tx,
            },
        );

        RegisteredSession {
            session_id,
            registry: self.clone(),
            live_output_tx,
            kill_rx,
        }
    }

    /// Subscribe to real-time screen output of an active session for admin Live Watch.
    #[must_use]
    pub fn subscribe_live_output(&self, session_id: Uuid) -> Option<broadcast::Receiver<Bytes>> {
        self.entries
            .get(&session_id)
            .map(|e| e.live_output_tx.subscribe())
    }

    /// Current watcher count subscribed to a live session.
    #[must_use]
    pub fn watcher_count(&self, session_id: Uuid) -> usize {
        self.entries
            .get(&session_id)
            .map(|e| e.live_output_tx.receiver_count())
            .unwrap_or(0)
    }

    /// Immediately terminate a session hosted on this node.
    pub fn kill_local(&self, session_id: Uuid, reason: String) -> bool {
        if let Some(entry) = self.entries.get(&session_id) {
            let _ = entry.kill_tx.send(Some(reason));
            true
        } else {
            false
        }
    }

    /// Snapshot metadata of all currently active sessions on this node.
    #[must_use]
    pub fn list_active(&self) -> Vec<ActiveSessionMeta> {
        self.entries.iter().map(|e| e.meta.clone()).collect()
    }
}
