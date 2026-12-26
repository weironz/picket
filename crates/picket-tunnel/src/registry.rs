use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use picket_core::AppError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};
use uuid::Uuid;

use crate::protocol::{
    ERR_CIDR_NOT_ALLOWED, TunnelOpenRequest, TunnelOpenResponse, read_control_frame,
    write_control_frame,
};

/// A bidirectional Tokio-compatible TCP tunnel stream multiplexed over an agent's Yamux session.
pub type TunnelStream = Compat<yamux::Stream>;

pub(crate) type OpenStreamRequest = oneshot::Sender<Result<yamux::Stream, AppError>>;

struct AgentTunnelHandle {
    conn_id: Uuid,
    open_tx: mpsc::Sender<OpenStreamRequest>,
    shutdown_tx: watch::Sender<bool>,
    connected_at: DateTime<Utc>,
}

/// In-memory registry of currently connected reverse-tunnel `picket-agent` nodes.
#[derive(Clone, Default)]
pub struct AgentTunnelRegistry {
    agents: Arc<DashMap<Uuid, AgentTunnelHandle>>,
}

impl AgentTunnelRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly connected agent tunnel driver, replacing any stale prior connection.
    pub(crate) fn register(
        &self,
        agent_id: Uuid,
        conn_id: Uuid,
        open_tx: mpsc::Sender<OpenStreamRequest>,
        shutdown_tx: watch::Sender<bool>,
    ) {
        if let Some((_, old)) = self.agents.remove(&agent_id) {
            let _ = old.shutdown_tx.send(true);
        }
        self.agents.insert(
            agent_id,
            AgentTunnelHandle {
                conn_id,
                open_tx,
                shutdown_tx,
                connected_at: Utc::now(),
            },
        );
    }

    /// Remove an agent entry only if it still belongs to `conn_id` (prevents race on reconnect).
    pub(crate) fn unregister_if_same(&self, agent_id: Uuid, conn_id: Uuid) {
        self.agents
            .remove_if(&agent_id, |_, handle| handle.conn_id == conn_id);
    }

    /// Forcefully disconnect an online agent (e.g. upon admin revocation).
    pub fn disconnect(&self, agent_id: Uuid) -> bool {
        if let Some((_, handle)) = self.agents.remove(&agent_id) {
            let _ = handle.shutdown_tx.send(true);
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn is_online(&self, agent_id: Uuid) -> bool {
        self.agents.contains_key(&agent_id)
    }

    #[must_use]
    pub fn connected_at(&self, agent_id: Uuid) -> Option<DateTime<Utc>> {
        self.agents.get(&agent_id).map(|h| h.connected_at)
    }

    #[must_use]
    pub fn online_agent_ids(&self) -> Vec<Uuid> {
        self.agents.iter().map(|entry| *entry.key()).collect()
    }

    /// Open a multiplexed bidirectional TCP stream through an online `picket-agent` to `target_host:target_port`.
    pub async fn open_tcp_stream(
        &self,
        agent_id: Uuid,
        target_host: &str,
        target_port: u16,
        session_id: Uuid,
    ) -> Result<TunnelStream, AppError> {
        let open_tx = self
            .agents
            .get(&agent_id)
            .map(|entry| entry.open_tx.clone())
            .ok_or_else(|| {
                AppError::Protocol(format!(
                    "target reverse-tunnel agent {agent_id} is currently offline"
                ))
            })?;

        let (reply_tx, reply_rx) = oneshot::channel();
        open_tx.send(reply_tx).await.map_err(|_| {
            AppError::Protocol(format!(
                "agent {agent_id} tunnel driver closed unexpectedly"
            ))
        })?;

        let raw_stream = timeout(Duration::from_secs(15), reply_rx)
            .await
            .map_err(|_| {
                AppError::Protocol(format!("timed out opening stream on agent {agent_id}"))
            })?
            .map_err(|_| {
                AppError::Protocol(format!("agent {agent_id} dropped stream open response"))
            })??;

        let mut stream = raw_stream.compat();
        let req = TunnelOpenRequest {
            target_host: target_host.to_owned(),
            target_port,
            session_id,
        };
        timeout(
            Duration::from_secs(15),
            write_control_frame(&mut stream, &req),
        )
        .await
        .map_err(|_| {
            AppError::Protocol(format!(
                "timed out writing tunnel handshake to agent {agent_id}"
            ))
        })??;

        let resp: TunnelOpenResponse =
            timeout(Duration::from_secs(15), read_control_frame(&mut stream))
                .await
                .map_err(|_| {
                    AppError::Protocol(format!(
                        "timed out waiting for tunnel dial response from agent {agent_id}"
                    ))
                })??;

        if !resp.ok {
            let code = resp.error_code.unwrap_or_else(|| "tunnel_error".into());
            let detail = resp
                .error
                .unwrap_or_else(|| "agent rejected tunnel stream".into());
            if code == ERR_CIDR_NOT_ALLOWED {
                return Err(AppError::Forbidden(format!(
                    "agent {agent_id} blocked target {target_host}:{target_port}: {detail} ({code})"
                )));
            }
            return Err(AppError::Protocol(format!(
                "agent {agent_id} failed to dial {target_host}:{target_port}: {detail} ({code})"
            )));
        }

        Ok(stream)
    }
}
