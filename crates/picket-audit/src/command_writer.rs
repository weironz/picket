use std::time::Duration;

use chrono::Utc;
use picket_core::new_id_v7;
use picket_db::{PicketRepo, SessionCommandRow};
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;

/// Asynchronous batched writer pushing extracted session commands into PostgreSQL partitioned `session_commands`.
#[derive(Clone)]
pub struct AsyncCommandWriter {
    tx: mpsc::Sender<SessionCommandRow>,
}

impl AsyncCommandWriter {
    /// Spawn a background batching worker (flushes every 200ms or every 50 commands via `UNNEST`).
    #[must_use]
    pub fn spawn(repo: PicketRepo) -> Self {
        let (tx, mut rx) = mpsc::channel::<SessionCommandRow>(2048);

        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(64);
            let mut ticker = tokio::time::interval(Duration::from_millis(200));

            loop {
                tokio::select! {
                    maybe_row = rx.recv() => {
                        match maybe_row {
                            Some(row) => {
                                batch.push(row);
                                if batch.len() >= 50 {
                                    flush_batch(&repo, &mut batch).await;
                                }
                            }
                            None => {
                                flush_batch(&repo, &mut batch).await;
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !batch.is_empty() {
                            flush_batch(&repo, &mut batch).await;
                        }
                    }
                }
            }
        });

        Self { tx }
    }

    /// Enqueue a single command event for asynchronous batch persistence.
    pub async fn record(
        &self,
        session_id: Uuid,
        offset_ms: i64,
        channel_type: &str,
        command_text: String,
        risk_action: &str,
    ) {
        let row = SessionCommandRow {
            id: new_id_v7(),
            session_id,
            executed_at: Utc::now(),
            offset_ms,
            channel_type: channel_type.to_string(),
            command_text,
            risk_action: risk_action.to_string(),
        };
        if let Err(err) = self.tx.send(row).await {
            warn!(error = %err, "AsyncCommandWriter channel closed while enqueueing command");
        }
    }
}

async fn flush_batch(repo: &PicketRepo, batch: &mut Vec<SessionCommandRow>) {
    if batch.is_empty() {
        return;
    }
    if let Err(err) = repo.batch_insert_session_commands(batch).await {
        warn!(error = %err, count = batch.len(), "failed to flush session command batch to PostgreSQL");
    }
    batch.clear();
}
