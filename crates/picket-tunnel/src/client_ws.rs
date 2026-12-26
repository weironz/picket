use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use picket_core::AppError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{debug, info, warn};
use uuid::Uuid;
use yamux::{Connection, Mode};

use crate::protocol::{
    CidrGuard, ERR_DIAL_FAILED, TunnelOpenRequest, TunnelOpenResponse, read_control_frame,
    write_control_frame, yamux_config,
};

/// Configuration for running an outbound `picket-agent` reverse tunnel connection.
#[derive(Debug, Clone)]
pub struct AgentTunnelClientConfig {
    /// Control-plane base HTTP/HTTPS/WS/WSS URL (e.g. `http://127.0.0.1:8443` or `https://picket.example.com`).
    pub server_url: String,
    pub agent_id: Uuid,
    pub auth_token: String,
    pub cert_fingerprint: String,
    pub version: String,
    pub allowed_cidrs: Vec<String>,
}

/// Connect outbound to `picket-server`'s `/api/v1/agent/tunnel` and serve multiplexed TCP dials until disconnect or shutdown.
pub async fn run_agent_tunnel_once(
    cfg: &AgentTunnelClientConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), AppError> {
    let cidr_guard = Arc::new(CidrGuard::from_cidrs(&cfg.allowed_cidrs)?);
    let ws_url = build_tunnel_ws_url(&cfg.server_url)?;

    let mut request = ws_url
        .into_client_request()
        .map_err(|e| AppError::Config(format!("invalid tunnel WebSocket URL: {e}")))?;
    let headers = request.headers_mut();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", cfg.auth_token))
            .map_err(|e| AppError::Config(format!("invalid agent auth header: {e}")))?,
    );
    headers.insert(
        "x-picket-agent-id",
        HeaderValue::from_str(&cfg.agent_id.to_string())
            .map_err(|e| AppError::Config(format!("invalid agent id header: {e}")))?,
    );
    headers.insert(
        "x-picket-agent-cert-fingerprint",
        HeaderValue::from_str(&cfg.cert_fingerprint)
            .map_err(|e| AppError::Config(format!("invalid cert fingerprint header: {e}")))?,
    );
    headers.insert(
        "x-picket-agent-version",
        HeaderValue::from_str(&cfg.version)
            .map_err(|e| AppError::Config(format!("invalid agent version header: {e}")))?,
    );

    let (ws_stream, _resp) = connect_async(request)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to connect reverse tunnel WS: {e}")))?;

    info!(agent_id = %cfg.agent_id, url = %build_tunnel_ws_url(&cfg.server_url).unwrap_or_default(), "connected outbound reverse tunnel to control plane");

    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let (ws_bridge, yamux_io) = tokio::io::duplex(256 * 1024);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(ws_bridge);

    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<WsMessage>(256);
    let (local_stop_tx, mut local_stop_rx) = watch::channel(false);

    // Task 1: yamux bytes -> WS Binary
    let ws_out_data = ws_out_tx.clone();
    let mut stop_tx_pump = local_stop_rx.clone();
    let pump_to_ws = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                _ = stop_tx_pump.changed() => break,
                res = bridge_read.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if ws_out_data.send(WsMessage::Binary(buf[..n].to_vec().into())).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    // Task 2: Single WS Sink writer + 25s keepalive ping
    let mut stop_writer = local_stop_rx.clone();
    let ws_writer = tokio::spawn(async move {
        let mut ping_ticker = tokio::time::interval(Duration::from_secs(25));
        ping_ticker.tick().await;
        loop {
            tokio::select! {
                _ = stop_writer.changed() => {
                    let _ = ws_tx.send(WsMessage::Close(None)).await;
                    break;
                }
                _ = ping_ticker.tick() => {
                    if ws_tx.send(WsMessage::Ping(b"agent".to_vec().into())).await.is_err() {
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

    // Task 3: WS Binary -> yamux reader
    let ws_out_pong = ws_out_tx.clone();
    let mut stop_rx_pump = local_stop_rx.clone();
    let pump_from_ws = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx_pump.changed() => break,
                next_msg = ws_rx.next() => {
                    match next_msg {
                        Some(Ok(WsMessage::Binary(data))) => {
                            if bridge_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(WsMessage::Ping(payload))) => {
                            let _ = ws_out_pong.try_send(WsMessage::Pong(payload));
                        }
                        Some(Ok(WsMessage::Pong(_) | WsMessage::Text(_) | WsMessage::Frame(_))) => {}
                        Some(Ok(WsMessage::Close(_))) | None => break,
                        Some(Err(err)) => {
                            debug!(error = %err, "agent reverse tunnel WS closed");
                            break;
                        }
                    }
                }
            }
        }
        let _ = bridge_write.shutdown().await;
    });

    // Main Yamux accept loop (Agent acts as Mode::Server accepting streams opened by Control Plane)
    let mut conn = Connection::new(yamux_io.compat(), yamux_config(), Mode::Server);
    let mut result = Ok(());
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = local_stop_rx.changed() => break,
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                match inbound {
                    Some(Ok(stream)) => {
                        let guard = cidr_guard.clone();
                        tokio::spawn(async move {
                            handle_inbound_tunnel_stream(stream, guard).await;
                        });
                    }
                    Some(Err(err)) => {
                        result = Err(AppError::Protocol(format!("agent yamux error: {err}")));
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    let _ = local_stop_tx.send(true);
    pump_to_ws.abort();
    pump_from_ws.abort();
    ws_writer.abort();
    result
}

async fn handle_inbound_tunnel_stream(raw_stream: yamux::Stream, cidr_guard: Arc<CidrGuard>) {
    let mut stream = raw_stream.compat();
    let req: TunnelOpenRequest =
        match timeout(Duration::from_secs(10), read_control_frame(&mut stream)).await {
            Ok(Ok(req)) => req,
            Ok(Err(err)) => {
                debug!(error = %err, "invalid tunnel open handshake frame");
                return;
            }
            Err(_) => {
                debug!("timed out waiting for tunnel open handshake frame");
                return;
            }
        };

    let target_addr = match cidr_guard
        .resolve_and_validate(&req.target_host, req.target_port)
        .await
    {
        Ok(addr) => addr,
        Err((code, msg)) => {
            warn!(
                session_id = %req.session_id,
                target = %req.target_host,
                port = req.target_port,
                code,
                reason = %msg,
                "rejected tunnel dial request by CIDR policy"
            );
            let _ = write_control_frame(&mut stream, &TunnelOpenResponse::err(code, msg)).await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let mut target_tcp = match timeout(Duration::from_secs(10), TcpStream::connect(target_addr))
        .await
    {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(err)) => {
            let msg = format!("TCP connect to {target_addr} failed: {err}");
            warn!(session_id = %req.session_id, %target_addr, error = %err, "agent target dial failed");
            let _ =
                write_control_frame(&mut stream, &TunnelOpenResponse::err(ERR_DIAL_FAILED, msg))
                    .await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(_) => {
            let msg = format!("TCP connect to {target_addr} timed out");
            warn!(session_id = %req.session_id, %target_addr, "agent target dial timed out");
            let _ =
                write_control_frame(&mut stream, &TunnelOpenResponse::err(ERR_DIAL_FAILED, msg))
                    .await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    if write_control_frame(&mut stream, &TunnelOpenResponse::ok())
        .await
        .is_err()
    {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target_tcp).await;
    let _ = target_tcp.shutdown().await;
    let _ = stream.shutdown().await;
}

/// Convert a control-plane base URL (`http://...`, `https://...`, `ws://...`, `wss://...`) into its `/api/v1/agent/tunnel` WS URL.
pub fn build_tunnel_ws_url(server_url: &str) -> Result<String, AppError> {
    let trimmed = server_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_owned()
    } else {
        return Err(AppError::Config(format!(
            "unsupported server URL scheme: '{server_url}'"
        )));
    };
    Ok(format!("{ws_base}/api/v1/agent/tunnel"))
}
