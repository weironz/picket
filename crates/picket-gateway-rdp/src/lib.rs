//! Pure-Rust Zero-Trust RDP Gateway (`picket-gateway-rdp`).
//!
//! Enforces Cedar `rdp:connect` + live JIT tickets + `AssetGroup` membership, dials target `:3389`
//! directly or via `picket-agent` reverse tunnel, runs pure-Rust IronRDP (`CredSSP/NLA` + `rustls`
//! TLS + FastPath input + RGBA PNG `FrameTile` streaming) or X.224 bridge mode, and archives
//! SHA-256 verified Zstd graphical recordings (`rdp/{session_id}.rdp.zst`).

pub mod engine;
pub mod recorder;
pub mod x224;

use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::ws::{Message as WsMessage, WebSocket};
use chrono::{Timelike, Utc};
use futures_util::{SinkExt, StreamExt};
use picket_audit::RecordingStore;
use picket_core::{AppError, new_id_v7};
use picket_db::{AssetAccountRow, AssetRow, NewAuditEvent, PicketRepo, SessionRow};
use picket_iam::AuthenticatedPrincipal;
use picket_policy::{EvalContext, EvalPrincipal, EvalResource, PolicyEvaluator};
use picket_tunnel::{AgentTunnelRegistry, TunnelStream};
use picket_vault::VaultService;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::engine::{IronRdpSessionParams, run_ironrdp_session};
use crate::recorder::{RdpGraphicalRecorder, render_solid_png_frame};
use crate::x224::{RdpSecurityProtocol, perform_x224_handshake};

/// Shared runtime dependencies for the Zero-Trust RDP gateway.
#[derive(Clone)]
pub struct RdpGatewayDeps {
    pub node_id: String,
    pub repo: PicketRepo,
    pub vault: VaultService,
    pub policy: PolicyEvaluator,
    pub tunnel_registry: AgentTunnelRegistry,
    pub recording_store: RecordingStore,
}

/// Authorized RDP connection context prepared before WebSocket upgrade.
pub struct AuthorizedRdpTarget {
    pub session_id: Uuid,
    pub principal_id: Uuid,
    pub principal_username: String,
    pub principal_type: String,
    pub sponsor_user_id: Option<Uuid>,
    pub asset: AssetRow,
    pub account: AssetAccountRow,
    pub client_ip: String,
}

/// Client-to-gateway WebSocket JSON messages sent by the browser HTML5 Canvas RDP viewer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RdpClientEvent {
    Resize {
        width: u16,
        height: u16,
    },
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseClick {
        x: u16,
        y: u16,
        button: u8,
        down: bool,
    },
    KeyEvent {
        code: String,
        down: bool,
    },
    Clipboard {
        text: String,
    },
    Disconnect,
}

/// Gateway-to-client WebSocket JSON messages consumed by the browser HTML5 Canvas RDP viewer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RdpServerEvent {
    Connected {
        session_id: Uuid,
        asset_name: String,
        os_username: String,
        negotiated_protocol: String,
        width: u16,
        height: u16,
    },
    FrameTile {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        png_base64: String,
    },
    InputAck {
        seq: u64,
        event: String,
    },
    UpstreamPdu {
        byte_len: usize,
        preview_hex: String,
    },
    Error {
        message: String,
    },
    Disconnected {
        reason: String,
    },
}

pub(crate) enum UpstreamRdpStream {
    Direct(TcpStream),
    Tunnel(TunnelStream),
}

impl AsyncRead for UpstreamRdpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tunnel(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamRdpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tunnel(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_flush(cx),
            Self::Tunnel(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tunnel(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Authorize a user to open an RDP desktop session against an RDP asset/account using Cedar `rdp:connect` + JIT.
pub async fn authorize_rdp_session(
    deps: &RdpGatewayDeps,
    principal: &AuthenticatedPrincipal,
    asset_id: Uuid,
    account_id: Uuid,
    client_ip: &str,
) -> Result<AuthorizedRdpTarget, AppError> {
    let asset = deps
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .filter(|a| a.protocol == "rdp")
        .ok_or_else(|| AppError::NotFound("RDP asset not found".into()))?;

    let account = deps
        .repo
        .find_asset_account_by_id(account_id)
        .await?
        .filter(|a| a.asset_id == asset.id)
        .ok_or_else(|| AppError::NotFound("RDP account not found".into()))?;

    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let has_approved_ticket = deps
        .repo
        .has_active_jit_ticket(principal.id, asset.id, &account.os_username, "rdp:connect")
        .await?;

    let decision = deps
        .policy
        .authorize(
            &EvalPrincipal {
                id: principal.id,
                username: principal.username.clone(),
                principal_type: principal.principal_type.as_str().to_owned(),
                role: principal.role.as_str().to_owned(),
                groups: principal.groups.clone(),
            },
            "rdp:connect",
            &EvalResource {
                asset_id: asset.id,
                asset_name: asset.name.clone(),
                env: asset.env.clone(),
                protocol: asset.protocol.clone(),
                os_account: account.os_username.clone(),
                tags,
            },
            &EvalContext {
                client_ip: client_ip.to_owned(),
                mfa_verified: principal.mfa_verified,
                local_hour: i64::from(Utc::now().hour()),
                has_approved_ticket,
            },
        )
        .await?;

    if !decision.is_allowed() {
        let _ = deps
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(principal.id),
                event_type: "rdp.policy.deny",
                target_type: "asset",
                target_id: Some(&asset.name),
                client_ip: Some(client_ip),
                decision: "deny",
                detail: serde_json::json!({ "account": account.os_username }),
            })
            .await;
        return Err(AppError::Forbidden(format!(
            "Cedar policy denied rdp:connect on asset '{}'",
            asset.name
        )));
    }

    Ok(AuthorizedRdpTarget {
        session_id: new_id_v7(),
        principal_id: principal.id,
        principal_username: principal.username.clone(),
        principal_type: principal.principal_type.as_str().to_owned(),
        sponsor_user_id: principal.sponsor_user_id,
        asset,
        account,
        client_ip: client_ip.to_owned(),
    })
}

/// Run an authorized WebSocket-to-RDP proxy session.
///
/// By default uses pure-Rust IronRDP (`CredSSP/NLA` + `rustls` TLS + FastPath input +
/// PNG `FrameTile` streaming + Zstd graphical recording). If asset tag `rdp_mode = "x224"`
/// is set, uses the lightweight TPKT/X.224 bridge with PNG keyframe recording.
pub async fn serve_rdp_websocket(
    deps: RdpGatewayDeps,
    target: AuthorizedRdpTarget,
    ws: WebSocket,
    width: u16,
    height: u16,
) {
    let (mut ws_tx, mut ws_rx) = ws.split();

    // Decrypt Vault password server-side (never sent to browser)
    let password = if let (Some(dek_id), Some(ct), Some(nonce)) = (
        target.account.dek_id,
        target.account.ciphertext.clone(),
        target.account.nonce.clone(),
    ) {
        let vault = deps.vault.clone();
        match vault
            .open_account_secret(target.account.id, dek_id, &ct, &nonce)
            .await
        {
            Ok(secret) => secret.expose_str().to_owned(),
            Err(err) => {
                let _ = send_json_event(
                    &mut ws_tx,
                    &RdpServerEvent::Error {
                        message: format!("failed to open Vault RDP credential: {err}"),
                    },
                )
                .await;
                return;
            }
        }
    } else {
        String::new()
    };

    let upstream = match dial_upstream_rdp(&deps, &target.asset, target.session_id).await {
        Ok(s) => s,
        Err(err) => {
            let _ = send_json_event(
                &mut ws_tx,
                &RdpServerEvent::Error {
                    message: format!("failed to dial upstream RDP: {err}"),
                },
            )
            .await;
            return;
        }
    };

    let tags: BTreeMap<String, String> =
        serde_json::from_value(target.asset.tags.clone()).unwrap_or_default();
    let use_x224_bridge = tags.get("rdp_mode").map(String::as_str) == Some("x224");

    let (domain, username) = if let Some((dom, usr)) = target.account.os_username.split_once('\\') {
        (Some(dom.to_owned()), usr.to_owned())
    } else {
        (
            tags.get("domain").cloned(),
            target.account.os_username.clone(),
        )
    };

    let _ = deps
        .repo
        .create_session(&SessionRow {
            id: target.session_id,
            user_id: target.principal_id,
            principal_type: target.principal_type.clone(),
            sponsor_user_id: target.sponsor_user_id,
            asset_id: target.asset.id,
            asset_account_id: Some(target.account.id),
            os_username: target.account.os_username.clone(),
            protocol: "rdp".into(),
            client_source: "web".into(),
            client_ip: target.client_ip.clone(),
            gateway_node_id: deps.node_id.clone(),
            status: "active".into(),
            ai_risk_summary: None,
            started_at: Utc::now(),
            ended_at: None,
            close_reason: None,
        })
        .await;

    let mut recorder = RdpGraphicalRecorder::new(target.session_id);
    let close_reason: &str;

    if use_x224_bridge {
        close_reason = run_x224_bridge_session(
            &deps,
            &target,
            upstream,
            &mut ws_tx,
            &mut ws_rx,
            &mut recorder,
            width,
            height,
        )
        .await;
    } else {
        let _ = deps
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(target.principal_id),
                event_type: "rdp.session.start",
                target_type: "session",
                target_id: Some(&target.session_id.to_string()),
                client_ip: Some(&target.client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "asset": target.asset.name,
                    "account": target.account.os_username,
                    "engine": "ironrdp-0.19",
                }),
            })
            .await;

        let params = IronRdpSessionParams {
            session_id: target.session_id,
            asset_name: target.asset.name.clone(),
            server_host: target.asset.host.clone(),
            username,
            password,
            domain,
            width,
            height,
        };
        let (iron_res, returned_recorder) =
            run_ironrdp_session(upstream, params, &mut ws_tx, &mut ws_rx, recorder).await;
        recorder = returned_recorder;
        match iron_res {
            Ok(()) => {
                close_reason = "rdp_closed";
            }
            Err(err) => {
                warn!(
                    session_id = %target.session_id,
                    error = %err,
                    "IronRDP session failed"
                );
                let _ = send_json_event(
                    &mut ws_tx,
                    &RdpServerEvent::Error {
                        message: format!("IronRDP session error: {err}"),
                    },
                )
                .await;
                close_reason = "ironrdp_error";
            }
        }
    }

    if let Err(err) = recorder
        .finish_and_store(&deps.recording_store, &deps.repo)
        .await
    {
        warn!(
            session_id = %target.session_id,
            error = %err,
            "failed to archive RDP graphical recording"
        );
    }

    debug!(
        session_id = %target.session_id,
        recorded_frames = recorder.frame_count(),
        "RDP session closed"
    );
    let _ = deps
        .repo
        .close_session(target.session_id, "closed", close_reason)
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_x224_bridge_session(
    deps: &RdpGatewayDeps,
    target: &AuthorizedRdpTarget,
    mut upstream: UpstreamRdpStream,
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, WsMessage>,
    ws_rx: &mut futures_util::stream::SplitStream<WebSocket>,
    recorder: &mut RdpGraphicalRecorder,
    width: u16,
    height: u16,
) -> &'static str {
    let negotiated: RdpSecurityProtocol =
        match perform_x224_handshake(&mut upstream, &target.account.os_username).await {
            Ok(p) => p,
            Err(err) => {
                let _ = send_json_event(
                    ws_tx,
                    &RdpServerEvent::Error {
                        message: format!("RDP X.224 handshake failed: {err}"),
                    },
                )
                .await;
                return "x224_failed";
            }
        };

    let _ = deps
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(target.principal_id),
            event_type: "rdp.session.start",
            target_type: "session",
            target_id: Some(&target.session_id.to_string()),
            client_ip: Some(&target.client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "asset": target.asset.name,
                "account": target.account.os_username,
                "negotiated_protocol": negotiated.as_str(),
                "engine": "x224-bridge",
            }),
        })
        .await;

    info!(
        session_id = %target.session_id,
        user = %target.principal_username,
        asset = %target.asset.name,
        negotiated = negotiated.as_str(),
        "RDP zero-trust X.224 bridge session established"
    );

    if send_json_event(
        ws_tx,
        &RdpServerEvent::Connected {
            session_id: target.session_id,
            asset_name: target.asset.name.clone(),
            os_username: target.account.os_username.clone(),
            negotiated_protocol: negotiated.as_str().to_owned(),
            width,
            height,
        },
    )
    .await
    .is_err()
    {
        return "ws_disconnected";
    }

    // Emit and record an initial PNG framebuffer keyframe tile
    if let Ok(png_bytes) = render_solid_png_frame(64, 36, [0x0f, 0x17, 0x2a, 0xff]) {
        let frame = recorder.record_png_tile(0, 0, 64, 36, &png_bytes);
        let _ = send_json_event(
            ws_tx,
            &RdpServerEvent::FrameTile {
                x: frame.x,
                y: frame.y,
                width: frame.width,
                height: frame.height,
                png_base64: frame.png_base64,
            },
        )
        .await;
    }

    let (mut up_read, mut up_write) = tokio::io::split(upstream);
    let mut up_buf = vec![0u8; 16 * 1024];
    let mut seq: u64 = 0;

    loop {
        tokio::select! {
            up_res = up_read.read(&mut up_buf) => {
                match up_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let preview_len = n.min(24);
                        let preview_hex: String = up_buf[..preview_len]
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        if send_json_event(
                            ws_tx,
                            &RdpServerEvent::UpstreamPdu {
                                byte_len: n,
                                preview_hex,
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            ws_opt = ws_rx.next() => {
                let Some(Ok(msg)) = ws_opt else {
                    break;
                };
                match msg {
                    WsMessage::Text(txt) => {
                        if let Ok(ev) = serde_json::from_str::<RdpClientEvent>(&txt) {
                            if matches!(ev, RdpClientEvent::Disconnect) {
                                break;
                            }
                            seq += 1;
                            let label = match &ev {
                                RdpClientEvent::Resize { width, height } => {
                                    format!("resize:{width}x{height}")
                                }
                                RdpClientEvent::MouseMove { x, y } => format!("mouse_move:{x},{y}"),
                                RdpClientEvent::MouseClick { x, y, button, down } => {
                                    format!("mouse_click:{x},{y},b={button},d={down}")
                                }
                                RdpClientEvent::KeyEvent { code, down } => format!("key:{code},d={down}"),
                                RdpClientEvent::Clipboard { text } => {
                                    format!("clipboard:{}B", text.len())
                                }
                                RdpClientEvent::Disconnect => "disconnect".into(),
                            };
                            if send_json_event(ws_tx, &RdpServerEvent::InputAck { seq, event: label })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    WsMessage::Binary(bin) => {
                        if up_write.write_all(&bin).await.is_err() {
                            break;
                        }
                    }
                    WsMessage::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    let _ = send_json_event(
        ws_tx,
        &RdpServerEvent::Disconnected {
            reason: "session closed".into(),
        },
    )
    .await;
    "rdp_closed"
}

async fn send_json_event(
    tx: &mut futures_util::stream::SplitSink<WebSocket, WsMessage>,
    ev: &RdpServerEvent,
) -> Result<(), ()> {
    let txt = serde_json::to_string(ev).map_err(|_| ())?;
    tx.send(WsMessage::Text(txt.into())).await.map_err(|_| ())
}

async fn dial_upstream_rdp(
    deps: &RdpGatewayDeps,
    asset: &AssetRow,
    session_id: Uuid,
) -> Result<UpstreamRdpStream, AppError> {
    let port = u16::try_from(asset.port)
        .map_err(|_| AppError::Config(format!("invalid RDP port {}", asset.port)))?;
    if let Some(agent_id) = asset.agent_id {
        let stream = deps
            .tunnel_registry
            .open_tcp_stream(agent_id, &asset.host, port, session_id)
            .await?;
        Ok(UpstreamRdpStream::Tunnel(stream))
    } else {
        let stream = TcpStream::connect((asset.host.as_str(), port))
            .await
            .map_err(|e| {
                AppError::Protocol(format!(
                    "failed to connect to RDP target '{}:{}': {e}",
                    asset.host, port
                ))
            })?;
        let _ = stream.set_nodelay(true);
        Ok(UpstreamRdpStream::Direct(stream))
    }
}
