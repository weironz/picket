use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiResult;
use crate::extractors::{ClientIp, VerifiedUser};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct RdpWsQuery {
    pub width: Option<u16>,
    pub height: Option<u16>,
}

/// `GET /api/v1/ws/rdp/{asset_id}/{account_id}` — Zero-Trust RDP WebSocket gateway for HTML5 Canvas viewer.
pub async fn ws_rdp_handler(
    State(state): State<AppState>,
    VerifiedUser(principal): VerifiedUser,
    ClientIp(client_ip): ClientIp,
    Path((asset_id, account_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<RdpWsQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    let deps = state.rdp_gateway_deps();
    let target = picket_gateway_rdp::authorize_rdp_session(
        &deps, &principal, asset_id, account_id, &client_ip,
    )
    .await?;

    let width = q.width.unwrap_or(1280).clamp(640, 3840);
    let height = q.height.unwrap_or(800).clamp(480, 2160);

    Ok(ws.on_upgrade(move |socket| async move {
        picket_gateway_rdp::serve_rdp_websocket(deps, target, socket, width, height).await;
    }))
}
