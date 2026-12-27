use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use picket_core::AppError;
use picket_gateway_vnc::{close_vnc_session, open_authorized_vnc_session};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{ClientIp, VerifiedUser};
use crate::state::AppState;

/// WebSocket RFB binary bridge (`GET /api/v1/ws/vnc/{asset_id}/{account_id}`).
///
/// Server enforces Cedar `vnc:connect`, opens direct TCP or `picket-agent` reverse tunnel,
/// performs RFC 6143 DES VNC Auth using Vault credentials server-side (never exposed to browser),
/// sends a JSON handshake metadata text frame (`{type:"vnc_ready", width, height, desktop, session_id}`),
/// then relays raw RFB client/server messages bidirectionally.
pub async fn ws_vnc_handler(
    State(state): State<AppState>,
    VerifiedUser(user): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    let authorized = open_authorized_vnc_session(
        &state.vnc_gateway_deps(),
        user.id,
        &user.username,
        user.principal_type.as_str(),
        user.role.as_str(),
        user.mfa_verified,
        &client_ip,
        asset_id,
        account_id,
    )
    .await
    .map_err(ApiError)?;

    Ok(ws.on_upgrade(move |socket| relay_vnc_ws(state, authorized, socket)))
}

async fn relay_vnc_ws(
    state: AppState,
    authorized: picket_gateway_vnc::AuthorizedVncSession,
    socket: WebSocket,
) {
    let session_id = authorized.session_id;
    let init_meta = serde_json::json!({
        "type": "vnc_ready",
        "session_id": session_id,
        "asset_name": authorized.asset.name,
        "desktop": authorized.server_init.name,
        "width": authorized.server_init.width,
        "height": authorized.server_init.height,
        "bits_per_pixel": authorized.server_init.bits_per_pixel,
        "rfb_security_type": authorized.handshake.security_type,
    });

    let (mut ws_tx, mut ws_rx) = socket.split();
    if ws_tx
        .send(Message::Text(init_meta.to_string().into()))
        .await
        .is_err()
    {
        close_vnc_session(&state.repo, session_id, "browser closed before ready").await;
        return;
    }

    // Forward raw ServerInit so full RFB clients (noVNC / Canvas decoders) can initialize pixel format.
    if ws_tx
        .send(Message::Binary(
            authorized.server_init.raw_bytes.clone().into(),
        ))
        .await
        .is_err()
    {
        close_vnc_session(&state.repo, session_id, "browser closed after ready").await;
        return;
    }

    let (mut upstream_rx, mut upstream_tx) = tokio::io::split(authorized.stream);

    let to_browser = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match upstream_rx.read(&mut buf).await {
                Ok(0) => break "upstream closed",
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break "browser disconnected";
                    }
                }
                Err(_) => break "upstream read error",
            }
        }
    });

    let to_upstream = tokio::spawn(async move {
        let mut reason = "browser disconnected";
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Binary(data)) => {
                    if upstream_tx.write_all(&data).await.is_err() {
                        reason = "upstream write error";
                        break;
                    }
                    let _ = upstream_tx.flush().await;
                }
                Ok(Message::Close(_)) => {
                    reason = "browser closed";
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    reason = "ws read error";
                    break;
                }
            }
        }
        reason
    });

    let reason = tokio::select! {
        r = to_browser => r.unwrap_or("upstream finished"),
        r = to_upstream => r.unwrap_or("client finished"),
    };

    close_vnc_session(&state.repo, session_id, reason).await;
    let _ = AppError::Internal(String::new());
}
