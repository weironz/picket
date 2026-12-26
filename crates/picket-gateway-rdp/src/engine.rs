//! Pure-Rust IronRDP 0.19 session driver (`picket-gateway-rdp`).
//!
//! Performs full MS-RDPBCGR / X.224 / TLS (`ironrdp-tls` with `rustls-ring`) / NLA-CredSSP
//! handshake over either direct TCP or `picket-agent` reverse tunnel streams, decodes
//! server bitmap graphics into an `RgbA32` framebuffer, encodes dirty rectangles to PNG tiles
//! for HTML5 Canvas streaming + graphical recording, and translates browser DOM keyboard/mouse
//! events into RDP FastPath input PDUs.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::ws::{Message as WsMessage, WebSocket};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use ironrdp::connector::sspi::generator::NetworkRequest;
use ironrdp::connector::{
    self, ClientConnector, ConnectionResult, ConnectorError, ConnectorErrorExt as _,
    ConnectorResult, Credentials, DesktopSize, ServerName,
};
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode};
use ironrdp::pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp::pdu::geometry::Rectangle as _;
use ironrdp::pdu::input::fast_path::FastPathInputEvent;
use ironrdp::pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp::pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{
    FramedWrite as _, MovableTokioFramed, NetworkClient, connect_begin, connect_finalize,
    mark_as_upgraded,
};
use picket_core::AppError;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::recorder::{RdpGraphicalRecorder, encode_rgba_rect_to_png};
use crate::{RdpClientEvent, RdpServerEvent, UpstreamRdpStream};

/// Minimal `NetworkClient` for CredSSP/NTLM connections without an external KDC proxy.
struct NoopNetworkClient;

impl NetworkClient for NoopNetworkClient {
    async fn send(&mut self, _network_request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::general(
            "Kerberos KDC proxy is not configured; using NTLM/TLS authentication",
        ))
    }
}

/// Build an IronRDP client configuration supporting CredSSP (NLA) + TLS + standard RDP fallback.
#[allow(deprecated)]
#[must_use]
pub fn build_ironrdp_config(
    username: &str,
    password: &str,
    domain: Option<String>,
    width: u16,
    height: u16,
) -> connector::Config {
    connector::Config {
        credentials: Credentials::UsernamePassword {
            username: username.to_owned(),
            password: password.to_owned(),
        },
        domain,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0x0000_0409,
        keyboard_functional_keys_count: 12,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize {
            width: width.clamp(640, 3840),
            height: height.clamp(480, 2160),
        },
        monitor_layout: None,
        bitmap: None,
        client_build: 0,
        client_name: "picket-rdp-gw".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        platform: MajorPlatformType::UNIX,
        enable_server_pointer: false,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: None,
        compression_type: None,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
    }
}

/// Map browser DOM `KeyboardEvent.code` strings to PS/2 Set 1 RDP scancodes.
#[must_use]
pub fn dom_code_to_scancode(code: &str) -> Option<Scancode> {
    let pair: (bool, u8) = match code {
        "Escape" => (false, 0x01),
        "Digit1" => (false, 0x02),
        "Digit2" => (false, 0x03),
        "Digit3" => (false, 0x04),
        "Digit4" => (false, 0x05),
        "Digit5" => (false, 0x06),
        "Digit6" => (false, 0x07),
        "Digit7" => (false, 0x08),
        "Digit8" => (false, 0x09),
        "Digit9" => (false, 0x0A),
        "Digit0" => (false, 0x0B),
        "Minus" => (false, 0x0C),
        "Equal" => (false, 0x0D),
        "Backspace" => (false, 0x0E),
        "Tab" => (false, 0x0F),
        "KeyQ" => (false, 0x10),
        "KeyW" => (false, 0x11),
        "KeyE" => (false, 0x12),
        "KeyR" => (false, 0x13),
        "KeyT" => (false, 0x14),
        "KeyY" => (false, 0x15),
        "KeyU" => (false, 0x16),
        "KeyI" => (false, 0x17),
        "KeyO" => (false, 0x18),
        "KeyP" => (false, 0x19),
        "BracketLeft" => (false, 0x1A),
        "BracketRight" => (false, 0x1B),
        "Enter" => (false, 0x1C),
        "ControlLeft" => (false, 0x1D),
        "KeyA" => (false, 0x1E),
        "KeyS" => (false, 0x1F),
        "KeyD" => (false, 0x20),
        "KeyF" => (false, 0x21),
        "KeyG" => (false, 0x22),
        "KeyH" => (false, 0x23),
        "KeyJ" => (false, 0x24),
        "KeyK" => (false, 0x25),
        "KeyL" => (false, 0x26),
        "Semicolon" => (false, 0x27),
        "Quote" => (false, 0x28),
        "Backquote" => (false, 0x29),
        "ShiftLeft" => (false, 0x2A),
        "Backslash" => (false, 0x2B),
        "KeyZ" => (false, 0x2C),
        "KeyX" => (false, 0x2D),
        "KeyC" => (false, 0x2E),
        "KeyV" => (false, 0x2F),
        "KeyB" => (false, 0x30),
        "KeyN" => (false, 0x31),
        "KeyM" => (false, 0x32),
        "Comma" => (false, 0x33),
        "Period" => (false, 0x34),
        "Slash" => (false, 0x35),
        "ShiftRight" => (false, 0x36),
        "AltLeft" => (false, 0x38),
        "Space" => (false, 0x39),
        "CapsLock" => (false, 0x3A),
        "F1" => (false, 0x3B),
        "F2" => (false, 0x3C),
        "F3" => (false, 0x3D),
        "F4" => (false, 0x3E),
        "F5" => (false, 0x3F),
        "F6" => (false, 0x40),
        "F7" => (false, 0x41),
        "F8" => (false, 0x42),
        "F9" => (false, 0x43),
        "F10" => (false, 0x44),
        "F11" => (false, 0x57),
        "F12" => (false, 0x58),
        "ControlRight" => (true, 0x1D),
        "AltRight" => (true, 0x38),
        "Home" => (true, 0x47),
        "ArrowUp" => (true, 0x48),
        "PageUp" => (true, 0x49),
        "ArrowLeft" => (true, 0x4B),
        "ArrowRight" => (true, 0x4D),
        "End" => (true, 0x4F),
        "ArrowDown" => (true, 0x50),
        "PageDown" => (true, 0x51),
        "Insert" => (true, 0x52),
        "Delete" => (true, 0x53),
        "MetaLeft" => (true, 0x5B),
        "MetaRight" => (true, 0x5C),
        _ => return None,
    };
    Some(Scancode::from_u8(pair.0, pair.1))
}

/// Convert a browser WebSocket `RdpClientEvent` into IronRDP FastPath input events.
pub fn translate_client_event_to_fastpath(
    ev: &RdpClientEvent,
    input_db: &mut InputDatabase,
) -> Vec<FastPathInputEvent> {
    match ev {
        RdpClientEvent::MouseMove { x, y } => input_db
            .apply([Operation::MouseMove(MousePosition { x: *x, y: *y })])
            .into_vec(),
        RdpClientEvent::MouseClick { x, y, button, down } => {
            let mut out = input_db
                .apply([Operation::MouseMove(MousePosition { x: *x, y: *y })])
                .into_vec();
            if let Some(btn) = MouseButton::from_web_button(*button) {
                let op = if *down {
                    Operation::MouseButtonPressed(btn)
                } else {
                    Operation::MouseButtonReleased(btn)
                };
                out.extend(input_db.apply([op]));
            }
            out
        }
        RdpClientEvent::KeyEvent { code, down } => {
            if let Some(sc) = dom_code_to_scancode(code) {
                let op = if *down {
                    Operation::KeyPressed(sc)
                } else {
                    Operation::KeyReleased(sc)
                };
                input_db.apply([op]).into_vec()
            } else {
                Vec::new()
            }
        }
        RdpClientEvent::Clipboard { text } => {
            // Type printable ASCII/Unicode characters cleanly when clipboard paste is triggered
            let mut out = Vec::new();
            for ch in text.chars().take(512) {
                out.extend(input_db.apply([Operation::UnicodeKeyPressed(ch)]));
                out.extend(input_db.apply([Operation::UnicodeKeyReleased(ch)]));
            }
            out
        }
        RdpClientEvent::Resize { .. } | RdpClientEvent::Disconnect => Vec::new(),
    }
}

/// Parameters for driving a full pure-Rust IronRDP session.
pub struct IronRdpSessionParams {
    pub session_id: Uuid,
    pub asset_name: String,
    pub server_host: String,
    pub username: String,
    pub password: String,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
}

/// Perform full pure-Rust IronRDP connection (X.224 -> rustls TLS -> CredSSP/NLA -> MCS ->
/// ActiveStage) and bridge PNG framebuffer updates + FastPath keyboard/mouse events over channels.
///
/// Executes on a dedicated blocking thread with a `current_thread` Tokio runtime so CPU-intensive
/// bitmap decoding & PNG tile compression never block Axum's async executor threads.
pub(crate) async fn run_ironrdp_session(
    upstream: UpstreamRdpStream,
    params: IronRdpSessionParams,
    ws_tx: &mut SplitSink<WebSocket, WsMessage>,
    ws_rx: &mut SplitStream<WebSocket>,
    recorder: RdpGraphicalRecorder,
) -> (Result<(), AppError>, RdpGraphicalRecorder) {
    let (srv_tx, mut srv_rx) = tokio::sync::mpsc::channel::<RdpServerEvent>(128);
    let (cli_tx, cli_rx) = tokio::sync::mpsc::channel::<RdpClientEvent>(128);

    let worker = tokio::task::spawn_blocking(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                return (
                    Err(AppError::Internal(format!(
                        "failed to build IronRDP runtime: {e}"
                    ))),
                    recorder,
                );
            }
        };
        let mut rec = recorder;
        let res = rt.block_on(run_ironrdp_session_local(
            upstream, params, srv_tx, cli_rx, &mut rec,
        ));
        (res, rec)
    });

    // Bridge mpsc channels <-> Axum WebSocket concurrently until either side finishes
    loop {
        tokio::select! {
            srv_opt = srv_rx.recv() => {
                let Some(ev) = srv_opt else {
                    break;
                };
                if send_ws_event(ws_tx, &ev).await.is_err() {
                    let _ = cli_tx.send(RdpClientEvent::Disconnect).await;
                    break;
                }
            }
            ws_opt = ws_rx.next() => {
                let Some(Ok(msg)) = ws_opt else {
                    let _ = cli_tx.send(RdpClientEvent::Disconnect).await;
                    break;
                };
                match msg {
                    WsMessage::Text(txt) => {
                        if let Ok(ev) = serde_json::from_str::<RdpClientEvent>(&txt) {
                            let is_disc = matches!(ev, RdpClientEvent::Disconnect);
                            if cli_tx.send(ev).await.is_err() || is_disc {
                                break;
                            }
                        }
                    }
                    WsMessage::Close(_) => {
                        let _ = cli_tx.send(RdpClientEvent::Disconnect).await;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    drop(cli_tx);
    match worker.await {
        Ok(pair) => pair,
        Err(e) => (
            Err(AppError::Internal(format!("IronRDP task join error: {e}"))),
            RdpGraphicalRecorder::new(Uuid::nil()),
        ),
    }
}

async fn run_ironrdp_session_local(
    upstream: UpstreamRdpStream,
    params: IronRdpSessionParams,
    srv_tx: tokio::sync::mpsc::Sender<RdpServerEvent>,
    mut cli_rx: tokio::sync::mpsc::Receiver<RdpClientEvent>,
    recorder: &mut RdpGraphicalRecorder,
) -> Result<(), AppError> {
    let config = build_ironrdp_config(
        &params.username,
        &params.password,
        params.domain.clone(),
        params.width,
        params.height,
    );
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut connector = ClientConnector::new(config, client_addr);
    let mut framed = MovableTokioFramed::new(upstream);

    let should_upgrade = connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|e| AppError::Protocol(format!("IronRDP connect_begin failed: {e}")))?;

    let (raw_stream, leftover) = framed.into_inner();
    let (tls_stream, server_cert) = ironrdp_tls::upgrade(raw_stream, &params.server_host)
        .await
        .map_err(|e| AppError::Protocol(format!("IronRDP rustls TLS upgrade failed: {e}")))?;

    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&server_cert)
        .ok_or_else(|| {
            AppError::Protocol("failed to extract server TLS public key for CredSSP".into())
        })?
        .to_vec();

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut tls_framed = MovableTokioFramed::new_with_leftover(tls_stream, leftover);
    let mut network_client = NoopNetworkClient;

    let outcome = connect_finalize(
        upgraded,
        connector,
        &mut tls_framed,
        &mut network_client,
        ServerName::new(params.server_host.clone()),
        server_public_key,
        None,
    )
    .await
    .map_err(|e| AppError::Protocol(format!("IronRDP connect_finalize failed: {e}")))?;

    let connection_result: ConnectionResult = outcome
        .into_connected()
        .map_err(|e| AppError::Protocol(format!("IronRDP session redirected/rejected: {e}")))?;

    let desktop_w = connection_result.desktop_size.width;
    let desktop_h = connection_result.desktop_size.height;

    info!(
        session_id = %params.session_id,
        asset = %params.asset_name,
        width = desktop_w,
        height = desktop_h,
        "IronRDP pure-Rust graphical session connected"
    );

    if srv_tx
        .send(RdpServerEvent::Connected {
            session_id: params.session_id,
            asset_name: params.asset_name.clone(),
            os_username: params.username.clone(),
            negotiated_protocol: "ironrdp-tls-nla".into(),
            width: desktop_w,
            height: desktop_h,
        })
        .await
        .is_err()
    {
        return Ok(());
    }

    let mut image = DecodedImage::new(PixelFormat::RgbA32, desktop_w, desktop_h);
    let mut active_stage = ActiveStageBuilder {
        static_channels: connection_result.static_channels,
        user_channel_id: connection_result.user_channel_id,
        io_channel_id: connection_result.io_channel_id,
        message_channel_id: connection_result.message_channel_id,
        share_id: connection_result.share_id,
        compression_type: connection_result.compression_type,
        enable_server_pointer: connection_result.enable_server_pointer,
        pointer_software_rendering: connection_result.pointer_software_rendering,
    }
    .build();
    let mut input_db = InputDatabase::new();
    let mut seq: u64 = 0;

    loop {
        tokio::select! {
            pdu_res = tls_framed.read_pdu() => {
                let (action, payload) = match pdu_res {
                    Ok(frame) => frame,
                    Err(err) => {
                        debug!(session_id = %params.session_id, error = %err, "IronRDP upstream closed");
                        break;
                    }
                };

                let outputs = match active_stage.process(&mut image, action, &payload, None) {
                    Ok(out) => out,
                    Err(err) => {
                        warn!(session_id = %params.session_id, error = %err, "IronRDP ActiveStage error");
                        break;
                    }
                };

                let mut should_break = false;
                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(bytes) => {
                            if tls_framed.write_all(&bytes).await.is_err() {
                                should_break = true;
                                break;
                            }
                        }
                        ActiveStageOutput::GraphicsUpdate(rect) => {
                            let x = rect.left;
                            let y = rect.top;
                            let w = rect.width();
                            let h = rect.height();
                            match encode_rgba_rect_to_png(image.data(), image.width(), x, y, w, h) {
                                Ok(png_bytes) => {
                                    let frame = recorder.record_png_tile(x, y, w, h, &png_bytes);
                                    if srv_tx
                                        .send(RdpServerEvent::FrameTile {
                                            x: frame.x,
                                            y: frame.y,
                                            width: frame.width,
                                            height: frame.height,
                                            png_base64: frame.png_base64,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        should_break = true;
                                        break;
                                    }
                                }
                                Err(err) => {
                                    debug!(error = %err, "skipping invalid RDP graphics rect");
                                }
                            }
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            debug!(session_id = %params.session_id, ?reason, "IronRDP server terminated session");
                            should_break = true;
                            break;
                        }
                        _ => {}
                    }
                }
                if should_break {
                    break;
                }
            }
            ev_opt = cli_rx.recv() => {
                let Some(ev) = ev_opt else {
                    break;
                };
                if matches!(ev, RdpClientEvent::Disconnect) {
                    if let Ok(shutdown_frames) = active_stage.graceful_shutdown() {
                        for out in shutdown_frames {
                            if let ActiveStageOutput::ResponseFrame(bytes) = out {
                                let _ = tls_framed.write_all(&bytes).await;
                            }
                        }
                    }
                    break;
                }
                seq += 1;
                let fastpath_events = translate_client_event_to_fastpath(&ev, &mut input_db);
                if !fastpath_events.is_empty()
                    && let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fastpath_events)
                {
                    for out in outputs {
                        if let ActiveStageOutput::ResponseFrame(bytes) = out
                            && tls_framed.write_all(&bytes).await.is_err()
                        {
                            return Ok(());
                        }
                    }
                }
                let _ = srv_tx
                    .send(RdpServerEvent::InputAck {
                        seq,
                        event: format!("{ev:?}"),
                    })
                    .await;
            }
        }
    }

    let _ = srv_tx
        .send(RdpServerEvent::Disconnected {
            reason: "ironrdp session closed".into(),
        })
        .await;

    Ok(())
}

async fn send_ws_event(
    tx: &mut SplitSink<WebSocket, WsMessage>,
    ev: &RdpServerEvent,
) -> Result<(), AppError> {
    let txt = serde_json::to_string(ev)
        .map_err(|e| AppError::Internal(format!("RDP event JSON encode error: {e}")))?;
    tx.send(WsMessage::Text(txt.into()))
        .await
        .map_err(|_| AppError::Protocol("RDP WebSocket closed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ironrdp_config_and_translates_input_events() {
        let cfg = build_ironrdp_config(
            "Administrator",
            "Secret#123",
            Some("CORP".into()),
            1440,
            900,
        );
        assert!(cfg.enable_tls);
        assert!(cfg.enable_credssp);
        assert_eq!(cfg.desktop_size.width, 1440);
        assert_eq!(cfg.desktop_size.height, 900);

        let mut db = InputDatabase::new();
        let key_down = translate_client_event_to_fastpath(
            &RdpClientEvent::KeyEvent {
                code: "KeyA".into(),
                down: true,
            },
            &mut db,
        );
        assert_eq!(key_down.len(), 1);

        let click = translate_client_event_to_fastpath(
            &RdpClientEvent::MouseClick {
                x: 240,
                y: 120,
                button: 0,
                down: true,
            },
            &mut db,
        );
        assert_eq!(click.len(), 2);

        let clip = translate_client_event_to_fastpath(
            &RdpClientEvent::Clipboard { text: "hi".into() },
            &mut db,
        );
        assert_eq!(clip.len(), 4);
    }
}
