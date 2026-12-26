use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use picket_api_types::{TerminalControlSignal, TerminalWsFrame};
use picket_core::AppError;
use picket_db::NewAuditEvent;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AuditorUser, ClientIp};
use crate::state::AppState;

/// `GET /api/v1/ws/watch/:session_id` — read-only live screen tap for administrators & auditors.
pub async fn ws_live_watch_handler(
    State(state): State<AppState>,
    AuditorUser(auditor): AuditorUser,
    ClientIp(client_ip): ClientIp,
    Path(session_id): Path<Uuid>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let rx = state
        .registry
        .subscribe_live_output(session_id)
        .ok_or_else(|| {
            ApiError(AppError::NotFound(
                "session is not active on this gateway node".into(),
            ))
        })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(auditor.id),
            event_type: "session.live_watch.start",
            target_type: "session",
            target_id: Some(&session_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "auditor": auditor.username }),
        })
        .await;

    Ok(ws.on_upgrade(move |socket| run_live_watch(socket, session_id, rx)))
}

async fn run_live_watch(
    socket: WebSocket,
    session_id: Uuid,
    mut rx: broadcast::Receiver<bytes::Bytes>,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    if let Ok(encoded) = TerminalWsFrame::Control(TerminalControlSignal::SessionStarted {
        session_id: session_id.to_string(),
    })
    .encode()
    {
        let _ = ws_tx.send(Message::Binary(encoded.into())).await;
    }

    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(chunk) => {
                        if let Ok(encoded) = TerminalWsFrame::Data(chunk.to_vec()).encode()
                            && ws_tx.send(Message::Binary(encoded.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Slow watcher skips lagged frames without impacting the live operator.
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        if let Ok(encoded) = TerminalWsFrame::Control(TerminalControlSignal::SessionTerminated {
                            reason: "Watched session closed".to_string(),
                        }).encode() {
                            let _ = ws_tx.send(Message::Binary(encoded.into())).await;
                        }
                        let _ = ws_tx.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            ws_msg = ws_rx.next() => {
                // Watchers are strictly read-only: ignore any data frames and exit on close.
                match ws_msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}
