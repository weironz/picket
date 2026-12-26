use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use picket_api_types::{TerminalControlSignal, TerminalWsFrame};
use picket_core::{AppError, new_id_v7};
use picket_db::SessionRow;
use picket_gateway_ssh::{
    ActiveSessionMeta, BridgeClientInput, BridgeClientOutput, BridgeContext,
    run_interactive_pty_bridge,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct WsSshQuery {
    pub ticket: String,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}

const fn default_cols() -> u16 {
    120
}

const fn default_rows() -> u16 {
    40
}

/// `GET /api/v1/ws/ssh?ticket=...` — atomically consumes a one-time ticket and bridges binary PTY frames.
pub async fn ws_ssh_handler(
    State(state): State<AppState>,
    Query(query): Query<WsSshQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let consumed = state
        .ticket_store
        .consume_ticket(query.ticket.trim())
        .await?
        .ok_or_else(|| {
            ApiError(AppError::Unauthorized(
                "connection ticket is invalid, expired, or already used".into(),
            ))
        })?;

    let user = state
        .repo
        .find_user_by_id(consumed.user_id)
        .await?
        .ok_or_else(|| ApiError(AppError::Unauthorized("ticket user not found".into())))?;
    let asset = state
        .repo
        .find_asset_by_id(consumed.asset_id)
        .await?
        .ok_or_else(|| ApiError(AppError::NotFound("ticket asset not found".into())))?;
    let account = state
        .repo
        .find_asset_account_by_id(consumed.asset_account_id)
        .await?
        .filter(|a| a.asset_id == asset.id)
        .ok_or_else(|| ApiError(AppError::NotFound("ticket asset account not found".into())))?;

    let cols = query.cols.clamp(20, 400);
    let rows = query.rows.clamp(5, 200);

    Ok(ws.on_upgrade(move |socket| async move {
        if let Err(err) = run_ws_ssh_session(
            socket,
            state,
            user,
            asset,
            account,
            consumed.client_ip,
            cols,
            rows,
        )
        .await
        {
            warn!(error = %err, "WebSocket SSH session ended with error");
        }
    }))
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_ssh_session(
    socket: WebSocket,
    state: AppState,
    user: picket_db::UserRow,
    asset: picket_db::AssetRow,
    account: picket_db::AssetAccountRow,
    client_ip: String,
    cols: u16,
    rows: u16,
) -> Result<(), AppError> {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let session_id = new_id_v7();

    let upstream_handle = match state
        .upstream
        .connect_and_authenticate(session_id, &user.username, &asset, &account, false)
        .await
    {
        Ok(h) => h,
        Err(err) => {
            send_control(
                &mut ws_tx,
                TerminalControlSignal::Error {
                    message: format!("Upstream SSH connection failed: {err}"),
                },
            )
            .await;
            return Err(err);
        }
    };

    let upstream_channel = match upstream_handle.channel_open_session().await {
        Ok(ch) => ch,
        Err(err) => {
            send_control(
                &mut ws_tx,
                TerminalControlSignal::Error {
                    message: format!("Failed to open upstream SSH channel: {err}"),
                },
            )
            .await;
            return Err(AppError::Protocol(format!("channel_open_session: {err}")));
        }
    };

    if let Err(err) = upstream_channel
        .request_pty(
            true,
            "xterm-256color",
            u32::from(cols),
            u32::from(rows),
            0,
            0,
            &[],
        )
        .await
    {
        send_control(
            &mut ws_tx,
            TerminalControlSignal::Error {
                message: format!("Failed to request PTY: {err}"),
            },
        )
        .await;
        return Err(AppError::Protocol(format!("request_pty: {err}")));
    }

    if let Err(err) = upstream_channel.request_shell(true).await {
        send_control(
            &mut ws_tx,
            TerminalControlSignal::Error {
                message: format!("Failed to start remote shell: {err}"),
            },
        )
        .await;
        return Err(AppError::Protocol(format!("request_shell: {err}")));
    }

    let now = Utc::now();
    state
        .repo
        .create_session(&SessionRow {
            id: session_id,
            user_id: user.id,
            principal_type: user.principal_type.clone(),
            sponsor_user_id: user.sponsor_user_id,
            asset_id: asset.id,
            asset_account_id: Some(account.id),
            os_username: account.os_username.clone(),
            protocol: "ssh".to_string(),
            client_source: "web".to_string(),
            client_ip: client_ip.clone(),
            gateway_node_id: state.node_id.clone(),
            status: "active".to_string(),
            ai_risk_summary: None,
            started_at: now,
            ended_at: None,
            close_reason: None,
        })
        .await?;

    info!(
        %session_id,
        user = %user.username,
        asset = %asset.name,
        os_user = %account.os_username,
        "WebSocket SSH PTY session established"
    );

    send_control(
        &mut ws_tx,
        TerminalControlSignal::SessionStarted {
            session_id: session_id.to_string(),
        },
    )
    .await;

    let (bridge_in_tx, bridge_in_rx) = mpsc::channel::<BridgeClientInput>(128);
    let (bridge_out_tx, mut bridge_out_rx) = mpsc::channel::<BridgeClientOutput>(128);

    let bridge_ctx = BridgeContext {
        meta: ActiveSessionMeta {
            session_id,
            user_id: user.id,
            username: user.username.clone(),
            asset_id: asset.id,
            asset_name: asset.name.clone(),
            os_username: account.os_username.clone(),
            started_at: now,
        },
        client_ip,
        cols,
        rows,
        repo: state.repo.clone(),
        risk_matcher: state.risk_matcher.clone(),
        command_writer: state.command_writer.clone(),
        recording_store: state.recording_store.clone(),
        registry: state.registry.clone(),
    };

    let bridge_task = tokio::spawn(async move {
        let _keep_handle = upstream_handle;
        if let Err(err) =
            run_interactive_pty_bridge(upstream_channel, bridge_in_rx, bridge_out_tx, bridge_ctx)
                .await
        {
            warn!(%session_id, error = %err, "WS PTY bridge exited with error");
        }
    });

    // Forward BridgeClientOutput -> WebSocket Binary TerminalWsFrame
    let ws_writer = tokio::spawn(async move {
        while let Some(out) = bridge_out_rx.recv().await {
            let frame = match out {
                BridgeClientOutput::Data(bytes) => TerminalWsFrame::Data(bytes.to_vec()),
                BridgeClientOutput::Blocked { rule_name, reason } => {
                    TerminalWsFrame::Control(TerminalControlSignal::CommandBlocked {
                        rule_name,
                        reason,
                    })
                }
                BridgeClientOutput::Terminated { reason } => {
                    TerminalWsFrame::Control(TerminalControlSignal::SessionTerminated { reason })
                }
                BridgeClientOutput::ExitStatus(_) | BridgeClientOutput::Eof => {
                    let _ = ws_tx.send(Message::Close(None)).await;
                    break;
                }
            };
            if let Ok(encoded) = frame.encode()
                && ws_tx.send(Message::Binary(encoded.into())).await.is_err()
            {
                break;
            }
        }
    });

    // Forward WebSocket Binary TerminalWsFrame -> BridgeClientInput
    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Binary(payload) => match TerminalWsFrame::decode(&payload) {
                Ok(TerminalWsFrame::Data(data)) => {
                    if bridge_in_tx
                        .send(BridgeClientInput::Data(Bytes::from(data)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(TerminalWsFrame::Resize { cols, rows }) => {
                    let _ = bridge_in_tx
                        .send(BridgeClientInput::Resize { cols, rows })
                        .await;
                }
                Ok(TerminalWsFrame::Control(_)) | Err(_) => {}
            },
            Message::Text(text) => {
                // Allow plain UTF-8 text input as graceful fallback for simple WS clients.
                if bridge_in_tx
                    .send(BridgeClientInput::Data(Bytes::from(
                        text.as_bytes().to_vec(),
                    )))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Close(_) => {
                let _ = bridge_in_tx.send(BridgeClientInput::Close).await;
                break;
            }
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }

    let _ = bridge_in_tx.send(BridgeClientInput::Close).await;
    drop(bridge_in_tx);
    let _ = bridge_task.await;
    let _ = ws_writer.await;
    Ok(())
}

async fn send_control(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    signal: TerminalControlSignal,
) {
    if let Ok(encoded) = TerminalWsFrame::Control(signal).encode() {
        let _ = ws_tx.send(Message::Binary(encoded.into())).await;
    }
}
