use bytes::Bytes;
use picket_audit::{
    AsciinemaRecorder, AsyncCommandWriter, CommandRiskMatcher, RecordingStore, RiskDisposition,
    TerminalCommandTracker, format_block_banner,
};
use picket_core::AppError;
use picket_db::{NewAuditEvent, PicketRepo};
use russh::{Channel, ChannelMsg};
use tokio::sync::mpsc;
use tracing::{info, warn};
use uuid::Uuid;

use crate::registry::{ActiveSessionMeta, ActiveSessionRegistry};

/// Inbound frames fed from either a native SSH client channel or a WebSocket browser terminal.
#[derive(Debug)]
pub enum BridgeClientInput {
    Data(Bytes),
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Outbound frames emitted back to the client transport (native SSH or WebSocket).
#[derive(Debug)]
pub enum BridgeClientOutput {
    Data(Bytes),
    Blocked { rule_name: String, reason: String },
    Terminated { reason: String },
    ExitStatus(u32),
    Eof,
}

/// Dependencies required to run an audited, risk-enforced interactive PTY session bridge.
pub struct BridgeContext {
    pub meta: ActiveSessionMeta,
    pub client_ip: String,
    pub cols: u16,
    pub rows: u16,
    pub repo: PicketRepo,
    pub risk_matcher: CommandRiskMatcher,
    pub command_writer: AsyncCommandWriter,
    pub recording_store: RecordingStore,
    pub registry: ActiveSessionRegistry,
}

/// Run the shared bidirectional interactive PTY pump between an upstream `russh::Channel`
/// and any downstream client (native SSH or WebSocket), enforcing:
/// - Bounded backpressure (`client_out_tx`)
/// - Real-time `vte` command extraction & high-risk command blocking / termination
/// - Streaming `asciinema v2` `.cast.zst` recording + SHA-256 archival
/// - Live Watch fan-out & sub-200ms cluster-wide `KillSession` termination
pub async fn run_interactive_pty_bridge(
    mut upstream: Channel<russh::client::Msg>,
    mut client_in_rx: mpsc::Receiver<BridgeClientInput>,
    client_out_tx: mpsc::Sender<BridgeClientOutput>,
    ctx: BridgeContext,
) -> Result<(), AppError> {
    let session_id = ctx.meta.session_id;
    let user_id = ctx.meta.user_id;
    let title = format!(
        "{}@{} ({})",
        ctx.meta.username, ctx.meta.asset_name, ctx.meta.os_username
    );

    let mut recorder = AsciinemaRecorder::start(session_id, &title, ctx.cols, ctx.rows)?;
    let mut tracker = TerminalCommandTracker::new();
    let mut registered = ctx.registry.register(ctx.meta.clone());

    let mut final_status = "closed";
    let mut close_reason = "normal_eof".to_string();

    loop {
        tokio::select! {
            biased;

            // 1. Instant cluster-wide or local administrator KillSession signal
            changed = registered.kill_rx.changed() => {
                let maybe_reason = if changed.is_ok() {
                    registered.kill_rx.borrow().clone()
                } else {
                    None
                };
                if let Some(reason) = maybe_reason {
                    final_status = "terminated";
                    close_reason = reason.clone();
                    let banner = format!(
                        "\r\n\x1b[1;31m[PICKET] Session forcefully terminated: {reason}\x1b[0m\r\n"
                    );
                    let _ = recorder.record_output(banner.as_bytes());
                    let _ = registered.live_output_tx.send(Bytes::from(banner.clone()));
                    let _ = client_out_tx.send(BridgeClientOutput::Data(Bytes::from(banner))).await;
                    let _ = client_out_tx.send(BridgeClientOutput::Terminated { reason }).await;
                    let _ = upstream.close().await;
                    break;
                }
            }

            // 2. Client -> Upstream (keystrokes, resize, close) with pre-submit risk blocking
            maybe_in = client_in_rx.recv() => {
                match maybe_in {
                    Some(BridgeClientInput::Data(bytes)) => {
                        if let Some(cmd) = tracker.feed_stdin_and_peek_submit(&bytes) {
                            let eval = ctx.risk_matcher.evaluate(&cmd).await;
                            let offset_ms = recorder.elapsed_ms();
                            ctx.command_writer
                                .record(session_id, offset_ms, "pty", cmd.clone(), eval.disposition.as_str())
                                .await;

                            match eval.disposition {
                                RiskDisposition::Block => {
                                    let rule_name = eval.matched_rule.unwrap_or_else(|| "policy".into());
                                    let banner = format_block_banner(&rule_name, &cmd);
                                    let _ = recorder.record_output(&banner);
                                    let _ = registered.live_output_tx.send(Bytes::from(banner.clone()));
                                    let _ = client_out_tx.send(BridgeClientOutput::Data(Bytes::from(banner))).await;
                                    let _ = client_out_tx.send(BridgeClientOutput::Blocked {
                                        rule_name: rule_name.clone(),
                                        reason: format!("Command blocked: {cmd}"),
                                    }).await;
                                    let _ = ctx.repo.insert_audit_event(NewAuditEvent {
                                        actor_id: Some(user_id),
                                        event_type: "session.command.blocked",
                                        target_type: "session",
                                        target_id: Some(&session_id.to_string()),
                                        client_ip: Some(&ctx.client_ip),
                                        decision: "deny",
                                        detail: serde_json::json!({ "rule": rule_name, "command": cmd }),
                                    }).await;
                                    // Clear remote shell input line with Ctrl+C instead of forwarding Enter!
                                    let _ = upstream.data(&[0x03][..]).await;
                                    tracker.reset_after_block();
                                    continue;
                                }
                                RiskDisposition::TerminateSession => {
                                    let rule_name = eval.matched_rule.unwrap_or_else(|| "critical".into());
                                    final_status = "terminated";
                                    close_reason = format!("terminated by command rule '{rule_name}': {cmd}");
                                    let banner = format_block_banner(&rule_name, &cmd);
                                    let _ = recorder.record_output(&banner);
                                    let _ = registered.live_output_tx.send(Bytes::from(banner.clone()));
                                    let _ = client_out_tx.send(BridgeClientOutput::Data(Bytes::from(banner))).await;
                                    let _ = client_out_tx.send(BridgeClientOutput::Terminated {
                                        reason: close_reason.clone(),
                                    }).await;
                                    let _ = upstream.close().await;
                                    break;
                                }
                                RiskDisposition::AuditHigh => {
                                    let _ = ctx.repo.insert_audit_event(NewAuditEvent {
                                        actor_id: Some(user_id),
                                        event_type: "session.command.high_risk",
                                        target_type: "session",
                                        target_id: Some(&session_id.to_string()),
                                        client_ip: Some(&ctx.client_ip),
                                        decision: "allow",
                                        detail: serde_json::json!({
                                            "rule": eval.matched_rule,
                                            "command": cmd,
                                        }),
                                    }).await;
                                }
                                RiskDisposition::Allow => {}
                            }
                        }
                        if upstream.data(bytes.as_ref()).await.is_err() {
                            close_reason = "upstream_write_closed".to_string();
                            break;
                        }
                    }
                    Some(BridgeClientInput::Resize { cols, rows }) => {
                        let _ = upstream
                            .window_change(u32::from(cols), u32::from(rows), 0, 0)
                            .await;
                    }
                    Some(BridgeClientInput::Close) | None => {
                        close_reason = "client_disconnected".to_string();
                        let _ = upstream.eof().await;
                        let _ = upstream.close().await;
                        break;
                    }
                }
            }

            // 3. Upstream -> Client (PTY stdout/stderr, EOF, exit status)
            maybe_msg = upstream.wait() => {
                match maybe_msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let chunk = Bytes::copy_from_slice(data.as_ref());
                        tracker.feed_stdout(&chunk);
                        if let Err(err) = recorder.record_output(&chunk) {
                            warn!(%session_id, error = %err, "failed to record PTY output frame");
                        }
                        let _ = registered.live_output_tx.send(chunk.clone());
                        if client_out_tx.send(BridgeClientOutput::Data(chunk)).await.is_err() {
                            close_reason = "client_backpressure_closed".to_string();
                            break;
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        let _ = client_out_tx.send(BridgeClientOutput::ExitStatus(exit_status)).await;
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        let _ = client_out_tx.send(BridgeClientOutput::Eof).await;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    drop(registered);

    if let Err(err) = recorder
        .finish_and_archive(&ctx.recording_store, &ctx.repo)
        .await
    {
        warn!(%session_id, error = %err, "failed to archive asciinema session recording");
    }
    if let Err(err) = ctx
        .repo
        .close_session(session_id, final_status, &close_reason)
        .await
    {
        warn!(%session_id, error = %err, "failed to mark session closed in PostgreSQL");
    }

    info!(%session_id, status = final_status, reason = %close_reason, "interactive SSH session closed");
    Ok(())
}

/// Helper to create a clean UUID string reference for audit events.
#[allow(dead_code)]
pub fn session_id_str(id: Uuid) -> String {
    id.to_string()
}
