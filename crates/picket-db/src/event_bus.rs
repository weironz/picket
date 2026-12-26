use std::time::Duration;

use async_trait::async_trait;
use picket_core::{AppError, ControlEvent, ControlEventBus};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;
use tracing::{debug, error, warn};

/// PostgreSQL `LISTEN / NOTIFY` channel carrying cluster-wide control events.
pub const CONTROL_EVENTS_CHANNEL: &str = "picket_control_events";

/// Zero-Redis distributed control bus powered by PostgreSQL `LISTEN / NOTIFY` + in-process fan-out.
#[derive(Debug, Clone)]
pub struct PgControlEventBus {
    pool: PgPool,
    tx: broadcast::Sender<ControlEvent>,
}

impl PgControlEventBus {
    /// Start a `PgControlEventBus` and spawn its auto-reconnecting PostgreSQL listener loop.
    pub async fn start(pool: PgPool, capacity: usize) -> Result<Self, AppError> {
        let (tx, _) = broadcast::channel(capacity.max(64));
        let bus = Self {
            pool: pool.clone(),
            tx: tx.clone(),
        };

        // Establish initial listener eagerly so callers can publish immediately without race.
        let mut listener = PgListener::connect_with(&pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to start PgListener: {e}")))?;
        listener
            .listen(CONTROL_EVENTS_CHANNEL)
            .await
            .map_err(|e| AppError::Storage(format!("failed to listen on PG channel: {e}")))?;

        tokio::spawn(async move {
            let mut backoff_ms = 200u64;
            loop {
                match listener.recv().await {
                    Ok(notification) => {
                        backoff_ms = 200;
                        match serde_json::from_str::<ControlEvent>(notification.payload()) {
                            Ok(event) => {
                                debug!(?event, "received PostgreSQL control event");
                                let _ = tx.send(event);
                            }
                            Err(err) => {
                                warn!(error = %err, payload = notification.payload(), "ignoring malformed PG control event");
                            }
                        }
                    }
                    Err(err) => {
                        error!(error = %err, backoff_ms, "PgListener disconnected; reconnecting");
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(10_000);
                        if let Ok(mut fresh) = PgListener::connect_with(&pool).await
                            && fresh.listen(CONTROL_EVENTS_CHANNEL).await.is_ok()
                        {
                            listener = fresh;
                        }
                    }
                }
            }
        });

        Ok(bus)
    }
}

#[async_trait]
impl ControlEventBus for PgControlEventBus {
    async fn publish(&self, event: &ControlEvent) -> Result<(), AppError> {
        let payload = serde_json::to_string(event)
            .map_err(|e| AppError::Internal(format!("failed to serialize ControlEvent: {e}")))?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CONTROL_EVENTS_CHANNEL)
            .bind(payload)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to publish PG notify event: {e}")))?;
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.tx.subscribe()
    }
}
