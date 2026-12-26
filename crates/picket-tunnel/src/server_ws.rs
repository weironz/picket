use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use picket_core::{AppError, new_id_v7};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{debug, info, warn};
use uuid::Uuid;
use yamux::{Connection, Mode};

use crate::protocol::yamux_config;
use crate::registry::{AgentTunnelRegistry, OpenStreamRequest};

/// Drive a single connected `picket-agent` WebSocket tunnel on the control plane until disconnect or revocation.
pub async fn serve_agent_websocket<F>(
    agent_id: Uuid,
    ws: WebSocket,
    registry: AgentTunnelRegistry,
    on_heartbeat: F,
) where
    F: Fn() + Send + Sync + 'static,
{
    let conn_id = new_id_v7();
    let on_heartbeat = Arc::new(on_heartbeat);
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (ws_bridge, yamux_io) = tokio::io::duplex(256 * 1024);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(ws_bridge);

    let (open_tx, mut open_rx) = mpsc::channel::<OpenStreamRequest>(256);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    registry.register(agent_id, conn_id, open_tx, shutdown_tx.clone());
    info!(%agent_id, %conn_id, "picket-agent reverse tunnel connected");

    // Outbound WS frames channel (binary payloads + periodic ping frames)
    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<Message>(256);

    // Task 1: Forward yamux bytes -> WS Binary
    let ws_out_data = ws_out_tx.clone();
    let mut tx_shutdown = shutdown_rx.clone();
    let pump_to_ws = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                _ = tx_shutdown.changed() => break,
                read_res = bridge_read.read(&mut buf) => {
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let msg = Message::Binary(Bytes::copy_from_slice(&buf[..n]));
                            if ws_out_data.send(msg).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    // Task 2: Single WS Sink writer + 25s heartbeat ping
    let mut sink_shutdown = shutdown_rx.clone();
    let ws_writer = tokio::spawn(async move {
        let mut ping_ticker = tokio::time::interval(Duration::from_secs(25));
        ping_ticker.tick().await;
        loop {
            tokio::select! {
                _ = sink_shutdown.changed() => {
                    let _ = ws_tx.send(Message::Close(None)).await;
                    break;
                }
                _ = ping_ticker.tick() => {
                    if ws_tx.send(Message::Ping(Bytes::from_static(b"picket"))).await.is_err() {
                        break;
                    }
                }
                maybe_msg = ws_out_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    if ws_tx.send(msg).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Task 3: Forward WS Binary -> yamux reader, handle Ping/Pong heartbeat
    let hb_cb = on_heartbeat.clone();
    let ws_out_pong = ws_out_tx.clone();
    let mut rx_shutdown = shutdown_rx.clone();
    let pump_from_ws = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx_shutdown.changed() => break,
                next_msg = ws_rx.next() => {
                    match next_msg {
                        Some(Ok(Message::Binary(data))) => {
                            if bridge_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            hb_cb();
                            let _ = ws_out_pong.try_send(Message::Pong(payload));
                        }
                        Some(Ok(Message::Pong(_))) => {
                            hb_cb();
                        }
                        Some(Ok(Message::Text(_))) => {
                            hb_cb();
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(err)) => {
                            debug!(%agent_id, error = %err, "agent WS read closed");
                            break;
                        }
                    }
                }
            }
        }
        let _ = bridge_write.shutdown().await;
    });

    // Main Yamux driver (Control Plane acts as Mode::Client opening outbound streams to Agent)
    let mut conn = Connection::new(yamux_io.compat(), yamux_config(), Mode::Client);
    let mut pending_opens: VecDeque<OpenStreamRequest> = VecDeque::new();
    let driver_shutdown = shutdown_rx.clone();

    let driver_fut = poll_fn(|cx| {
        if *driver_shutdown.borrow() {
            return Poll::Ready(());
        }

        loop {
            let mut progressed = false;

            // 1. Drain any queued open-stream requests from the control plane
            while let Poll::Ready(maybe_req) = open_rx.poll_recv(cx) {
                match maybe_req {
                    Some(req) => {
                        pending_opens.push_back(req);
                        progressed = true;
                    }
                    None => return Poll::Ready(()),
                }
            }

            // 2. Fulfill pending outbound stream opens
            while !pending_opens.is_empty() {
                match conn.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        progressed = true;
                        if let Some(reply) = pending_opens.pop_front() {
                            let _ = reply.send(Ok(stream));
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        let msg = format!("yamux failed to open stream: {err}");
                        while let Some(reply) = pending_opens.pop_front() {
                            let _ = reply.send(Err(AppError::Protocol(msg.clone())));
                        }
                        return Poll::Ready(());
                    }
                    Poll::Pending => break,
                }
            }

            // 3. Drive Yamux I/O continuously so newly opened stream SYNs, window updates, and pings flush immediately
            loop {
                match conn.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_unexpected_inbound))) => {
                        progressed = true;
                    }
                    Poll::Ready(Some(Err(err))) => {
                        debug!(%agent_id, error = %err, "yamux server-side connection ended");
                        return Poll::Ready(());
                    }
                    Poll::Ready(None) => return Poll::Ready(()),
                    Poll::Pending => break,
                }
            }

            if !progressed {
                return Poll::Pending;
            }
        }
    });

    tokio::select! {
        () = driver_fut => {}
        _ = shutdown_rx.changed() => {}
    }

    // Fail any remaining pending stream open callers promptly
    while let Some(reply) = pending_opens.pop_front() {
        let _ = reply.send(Err(AppError::Protocol(format!(
            "agent {agent_id} disconnected"
        ))));
    }

    let _ = shutdown_tx.send(true);
    registry.unregister_if_same(agent_id, conn_id);
    pump_to_ws.abort();
    pump_from_ws.abort();
    ws_writer.abort();
    warn!(%agent_id, %conn_id, "picket-agent reverse tunnel disconnected");
}
