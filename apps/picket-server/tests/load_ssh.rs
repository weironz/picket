//! 500-Concurrent SSH Session Load & Stability Test (Step 10).
//!
//! Spawns 500 concurrent audited interactive SSH sessions against an in-process
//! mock `russh` SSH server, streaming continuous output, verifying VTE command
//! interception + `.cast.zst` zstd recording + ActiveSessionRegistry RAII cleanup
//! with zero panics, zero deadlocks, and zero leaked active session handles.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use picket_audit::{
    AsciinemaRecorder, CommandRiskMatcher, RecordingStore, RiskDisposition, TerminalCommandTracker,
    verify_and_decompress_cast,
};
use picket_core::{InMemoryEventBus, StorageBackendConfig, new_id_v7};
use picket_db::CommandRuleRow;
use picket_gateway_ssh::{ActiveSessionMeta, ActiveSessionRegistry};
use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server, Session};
use russh::{Channel, ChannelId, ChannelMsg, client, server};
use tokio::net::TcpListener;
use tokio::sync::Barrier;

const CONCURRENT_SESSIONS: usize = 500;

struct MockTargetServer {
    accepted: Arc<AtomicUsize>,
}

struct MockTargetHandler {
    channels: HashMap<ChannelId, ()>,
}

impl Server for MockTargetServer {
    type Handler = MockTargetHandler;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self::Handler {
        self.accepted.fetch_add(1, Ordering::Relaxed);
        MockTargetHandler {
            channels: HashMap::new(),
        }
    }
}

impl server::Handler for MockTargetHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), ());
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, Bytes::from_static(b"ops@load-target:~$ "))?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Echo back payload and close cleanly upon receiving `exit`
        session.data(channel, Bytes::copy_from_slice(data))?;
        if data.windows(4).any(|w| w == b"exit") {
            session.data(
                channel,
                Bytes::from_static(b"\r\nLOAD_STREAM_OK\r\nlogout\r\n"),
            )?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

struct AcceptAnyHostKey;
impl client::Handler for AcceptAnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_hundred_concurrent_audited_ssh_sessions_complete_cleanly() {
    let host_key = {
        let mut rng = rand::rng();
        PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("generate mock host key")
    };
    let mut srv_cfg = server::Config::default();
    srv_cfg.keys = vec![host_key];
    srv_cfg.inactivity_timeout = Some(Duration::from_secs(60));
    let srv_cfg = Arc::new(srv_cfg);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock SSH server");
    let target_addr = listener.local_addr().expect("mock addr");

    let accepted = Arc::new(AtomicUsize::new(0));
    let mut mock_srv = MockTargetServer {
        accepted: accepted.clone(),
    };
    let srv_task = tokio::spawn(async move {
        let _ = mock_srv.run_on_socket(srv_cfg, &listener).await;
    });

    // Shared Picket audit/registry/risk components exercised concurrently across all 500 sessions
    let bus = Arc::new(InMemoryEventBus::new(1024));
    let registry = ActiveSessionRegistry::new(bus);
    let rec_dir = std::env::temp_dir().join(format!("picket-load500-{}", new_id_v7()));
    let store = RecordingStore::from_config(&StorageBackendConfig::Local {
        dir: rec_dir.to_string_lossy().to_string(),
    })
    .expect("init local recording store");

    let rule_row = CommandRuleRow {
        id: new_id_v7(),
        name: "block-rm-rf".to_string(),
        pattern_type: "regex".to_string(),
        pattern: r"rm\s+-rf\s+/".to_string(),
        action: "block".to_string(),
        apply_tags: serde_json::json!({}),
        is_enabled: true,
        created_by: None,
        created_at: Utc::now(),
    };
    let compiled_rules = Arc::new(picket_audit::CompiledRuleSet::compile(&[rule_row]));

    let mut raw_client_cfg = client::Config::default();
    raw_client_cfg.inactivity_timeout = Some(Duration::from_secs(60));
    let client_cfg = Arc::new(raw_client_cfg);

    let start = Instant::now();
    let barrier = Arc::new(Barrier::new(CONCURRENT_SESSIONS));
    let completed = Arc::new(AtomicUsize::new(0));
    let blocked_count = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(CONCURRENT_SESSIONS);
    for idx in 0..CONCURRENT_SESSIONS {
        let cfg = client_cfg.clone();
        let reg = registry.clone();
        let st = store.clone();
        let rules = compiled_rules.clone();
        let bar = barrier.clone();
        let done = completed.clone();
        let blk = blocked_count.clone();

        handles.push(tokio::spawn(async move {
            let session_id = new_id_v7();
            let mut handle = client::connect(cfg, target_addr, AcceptAnyHostKey)
                .await
                .expect("connect to mock target");
            assert!(
                handle
                    .authenticate_password("ops", "load-pass")
                    .await
                    .expect("mock auth")
                    .success()
            );

            let mut channel = handle
                .channel_open_session()
                .await
                .expect("open mock channel");
            channel.request_shell(true).await.expect("request shell");

            let registered = reg.register(ActiveSessionMeta {
                session_id,
                user_id: new_id_v7(),
                username: format!("loaduser_{idx}"),
                asset_id: new_id_v7(),
                asset_name: "load-target".to_string(),
                os_username: "ops".to_string(),
                started_at: Utc::now(),
            });

            // Synchronize so all 500 sessions are simultaneously active and registered!
            bar.wait().await;

            let mut recorder =
                AsciinemaRecorder::start(session_id, "load-session", 120, 40).expect("recorder");
            let mut tracker = TerminalCommandTracker::new();

            // Verify high-risk command interception under 500x load
            if let Some(cmd) = tracker.feed_stdin_and_peek_submit(b"rm -rf /\r") {
                let eval = rules.evaluate(&cmd);
                assert_eq!(eval.disposition, RiskDisposition::Block);
                blk.fetch_add(1, Ordering::Relaxed);
                tracker.reset_after_block();
            }

            // Stream 5 output bursts + exit through the live SSH channel
            for burst in 0..5 {
                let payload = format!("echo load_msg_{idx}_{burst}\r");
                channel
                    .data(payload.as_bytes())
                    .await
                    .expect("send load payload");
            }
            channel.data(&b"exit\r"[..]).await.expect("send exit");

            let mut received_ok = false;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        let bytes = Bytes::copy_from_slice(data.as_ref());
                        tracker.feed_stdout(&bytes);
                        recorder.record_output(&bytes).expect("record output");
                        let _ = registered.live_output_tx.send(bytes.clone());
                        if String::from_utf8_lossy(&bytes).contains("LOAD_STREAM_OK") {
                            received_ok = true;
                        }
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
            assert!(received_ok, "session {idx} missed LOAD_STREAM_OK");

            let (compressed, sha256_checksum, _dur) =
                recorder.finish_bytes().expect("finalize recording");
            let object_key = format!("load/{session_id}.cast.zst");
            st.put_bytes(&object_key, compressed)
                .await
                .expect("store recording");

            // Spot-check SHA-256 integrity on every 50th recording
            if idx % 50 == 0 {
                let stored = st.get_bytes(&object_key).await.expect("read recording");
                let cast = verify_and_decompress_cast(&stored, &sha256_checksum)
                    .expect("checksum & zstd valid");
                assert!(cast.contains("LOAD_STREAM_OK"));
            }

            drop(registered);
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
            done.fetch_add(1, Ordering::Relaxed);
        }));
    }

    for h in handles {
        h.await.expect("load session task must not panic");
    }

    let elapsed = start.elapsed();
    assert_eq!(completed.load(Ordering::Relaxed), CONCURRENT_SESSIONS);
    assert_eq!(blocked_count.load(Ordering::Relaxed), CONCURRENT_SESSIONS);
    assert_eq!(
        registry.list_active().len(),
        0,
        "all 500 sessions must be cleanly unregistered with zero leaks"
    );

    let _ = std::any::type_name::<CommandRiskMatcher>();
    eprintln!(
        "PASS: {CONCURRENT_SESSIONS} concurrent audited SSH sessions completed in {elapsed:?} (0 leaks, 500/500 risk blocks, 500/500 .cast.zst archived)"
    );

    let _ = std::fs::remove_dir_all(&rec_dir);
    srv_task.abort();
}
