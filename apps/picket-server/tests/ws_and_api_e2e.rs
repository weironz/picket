use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use picket_api_types::{
    AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, CreateTicketRequest, CreateTicketResponse, LoginRequest, LoginResponse,
    PageResponse, PolicyDto, SecretType, SessionCommandDto, SftpEntryDto, SimulatePolicyRequest,
    SimulatePolicyResponse, SshCaPublicKeyResponse, TerminalControlSignal, TerminalWsFrame,
    TerminateSessionRequest, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_server::{AppState, build_router};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

fn test_config() -> PicketConfig {
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://picket:picket_dev_password@127.0.0.1:5432/picket".into());
    let master_hex = std::env::var("PICKET_MASTER_KEY").unwrap_or_else(|_| {
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()
    });
    let rec_dir = std::env::temp_dir().join(format!("picket-ws-e2e-{}", new_id_v7()));
    PicketConfig {
        role: NodeRole::All,
        node_id: "test-server-01".to_string(),
        public_url: "http://127.0.0.1:8443".to_string(),
        http_bind: "127.0.0.1:0".parse().expect("valid addr"),
        ssh_bind: "127.0.0.1:0".parse().expect("valid addr"),
        database_url: Some(database_url),
        master_key: Some(MasterKey::from_hex(&master_hex).expect("valid master key")),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: "admin".to_string(),
        init_admin_password: Some("AdminPass#2026".to_string()),
        session_idle_timeout_secs: 1800,
    }
}

#[tokio::test]
async fn rest_ws_ssh_live_watch_sftp_and_recording_e2e() {
    let cfg = test_config();
    let state = AppState::init(&cfg).await.expect("init AppState");

    // Sync SSH User CA pubkey to target-ssh mount so CA auth succeeds cleanly.
    let ca_pub = state.ssh_ca.user_ca_public_key().await;
    let ca_file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.dev-data/ca/picket_user_ca.pub");
    std::fs::write(&ca_file, format!("{ca_pub}\n")).expect("write target-ssh CA pubkey");

    // Create an isolated test admin user + ensure admins group & default Cedar policy exist.
    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 10..];
    let admin_user = format!("e2eadmin_{suffix}");
    let admin_pass = "E2eAdmin#2026";
    let admin_id = new_id_v7();
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash pw");

    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(admin_id)
    .bind(&admin_user)
    .bind(format!("{admin_user}@picket.test"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("insert test admin");

    sqlx::query(
        "INSERT INTO user_groups (id, name, description) \
         VALUES ($1, 'admins', 'Platform super administrators') \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(new_id_v7())
    .execute(&state.pool)
    .await
    .expect("ensure admins group");

    let admins_group_id: Uuid =
        sqlx::query_scalar("SELECT id FROM user_groups WHERE name = 'admins'")
            .fetch_one(&state.pool)
            .await
            .expect("admins group exists");
    sqlx::query(
        "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(admins_group_id)
    .bind(admin_id)
    .execute(&state.pool)
    .await
    .expect("bind admin to admins group");

    let default_policy = r#"permit (
    principal in Picket::UserGroup::"admins",
    action in [
        Picket::Action::"ssh:connect",
        Picket::Action::"ssh:exec",
        Picket::Action::"sftp:read",
        Picket::Action::"sftp:write"
    ],
    resource
);"#;
    sqlx::query(
        "INSERT INTO policies (id, name, description, cedar_text, is_enabled, created_by) \
         VALUES ($1, 'bootstrap-admins-access', 'Default access policy for platform administrators', $2, TRUE, $3) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(new_id_v7())
    .bind(default_policy)
    .bind(admin_id)
    .execute(&state.pool)
    .await
    .expect("ensure default policy");
    state.policy_evaluator.invalidate().await;

    // Bind Axum HTTP + WS server on an ephemeral port
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral HTTP port");
    let addr = listener.local_addr().expect("local addr");
    let base_http = format!("http://{addr}");
    let base_ws = format!("ws://{addr}");

    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 1. Login via REST API and capture session cookie
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("build reqwest client");

    let login_res = client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.to_string(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login request");
    assert_eq!(login_res.status(), 200);
    let raw_cookie = login_res
        .headers()
        .get("set-cookie")
        .expect("Set-Cookie header present")
        .to_str()
        .expect("valid cookie header")
        .split(';')
        .next()
        .expect("cookie kv")
        .to_string();
    let login_body: LoginResponse = login_res.json().await.expect("parse login body");
    assert!(login_body.authenticated);

    // 2. Verify /auth/me & /ca/ssh-user
    let ca_resp: SshCaPublicKeyResponse = client
        .get(format!("{base_http}/api/v1/ca/ssh-user"))
        .send()
        .await
        .expect("get CA")
        .error_for_status()
        .expect("CA 200")
        .json()
        .await
        .expect("parse CA JSON");
    assert!(ca_resp.public_key.starts_with("ssh-ed25519 "));
    assert!(ca_resp.install_command.contains("TrustedUserCAKeys"));

    // 3. Create SSH CA Asset & Account via REST API
    let asset_name = format!("ws-target-{suffix}");
    let asset: AssetDto = client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
            protocol: AssetProtocol::Ssh,
            host: "127.0.0.1".to_string(),
            port: 2223,
            auth_mode: AssetAuthMode::SshCa,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: Default::default(),
        })
        .send()
        .await
        .expect("create asset")
        .error_for_status()
        .expect("create asset 200")
        .json()
        .await
        .expect("parse asset");

    let account: AssetAccountDto = client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "ops".to_string(),
            secret_type: SecretType::NoneCa,
            secret_plaintext: None,
        })
        .send()
        .await
        .expect("create account")
        .error_for_status()
        .expect("create account 200")
        .json()
        .await
        .expect("parse account");

    // 4. Verify Cedar validation (invalid -> 400) + valid policy + simulator
    let bad_policy = client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("bad-{suffix}"),
            description: "invalid".into(),
            cedar_text: "permit (principal == ".into(),
            is_enabled: true,
        })
        .send()
        .await
        .expect("bad policy req");
    assert_eq!(bad_policy.status(), 400);

    let good_policy: PolicyDto = client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("extra-allow-{suffix}"),
            description: "extra audit rule".into(),
            cedar_text: r#"permit (principal in Picket::UserGroup::"admins", action == Picket::Action::"ssh:connect", resource);"#.into(),
            is_enabled: true,
        })
        .send()
        .await
        .expect("good policy req")
        .error_for_status()
        .expect("good policy 200")
        .json()
        .await
        .expect("parse policy");
    assert_eq!(good_policy.version, 1);

    let sim: SimulatePolicyResponse = client
        .post(format!("{base_http}/api/v1/policies/simulate"))
        .json(&SimulatePolicyRequest {
            user_id: admin_id,
            asset_id: asset.id,
            os_account: "ops".to_string(),
            action: "ssh:connect".to_string(),
            client_ip: "127.0.0.1".to_string(),
            mfa_verified: true,
            local_hour: 12,
            has_approved_ticket: false,
        })
        .send()
        .await
        .expect("simulate policy")
        .error_for_status()
        .expect("simulate 200")
        .json()
        .await
        .expect("parse sim");
    assert!(sim.allowed);

    // 5. Streaming Web SFTP upload -> ls -> download -> rm
    let remote_filename = format!("picket_sftp_{suffix}.txt");
    let file_content = format!("hello-picket-streaming-sftp-{suffix}\n");
    let form = reqwest::multipart::Form::new().part(
        "file",
        reqwest::multipart::Part::bytes(file_content.as_bytes().to_vec())
            .file_name(remote_filename.clone()),
    );
    client
        .post(format!(
            "{base_http}/api/v1/sftp/{}/{}/upload?path=/tmp",
            asset.id, account.id
        ))
        .multipart(form)
        .send()
        .await
        .expect("sftp upload")
        .error_for_status()
        .expect("sftp upload 200");

    let entries: Vec<SftpEntryDto> = client
        .get(format!(
            "{base_http}/api/v1/sftp/{}/{}/ls?path=/tmp",
            asset.id, account.id
        ))
        .send()
        .await
        .expect("sftp ls")
        .error_for_status()
        .expect("sftp ls 200")
        .json()
        .await
        .expect("parse sftp ls");
    assert!(entries.iter().any(|e| e.name == remote_filename));

    let downloaded = client
        .get(format!(
            "{base_http}/api/v1/sftp/{}/{}/download?path=/tmp/{}",
            asset.id, account.id, remote_filename
        ))
        .send()
        .await
        .expect("sftp download")
        .error_for_status()
        .expect("sftp download 200")
        .text()
        .await
        .expect("read download");
    assert_eq!(downloaded, file_content);

    client
        .delete(format!(
            "{base_http}/api/v1/sftp/{}/{}/rm?path=/tmp/{}",
            asset.id, account.id, remote_filename
        ))
        .send()
        .await
        .expect("sftp rm")
        .error_for_status()
        .expect("sftp rm 200");

    // 6. Issue one-time WebSocket ticket
    let ticket_resp: CreateTicketResponse = client
        .post(format!("{base_http}/api/v1/sessions/ticket"))
        .json(&CreateTicketRequest {
            asset_id: asset.id,
            asset_account_id: account.id,
        })
        .send()
        .await
        .expect("issue ticket")
        .error_for_status()
        .expect("ticket 200")
        .json()
        .await
        .expect("parse ticket");

    let ws_ssh_url = format!("{base_ws}{}", ticket_resp.ws_url);
    let (mut op_ws, _) = tokio_tungstenite::connect_async(&ws_ssh_url)
        .await
        .expect("operator WS connect");

    // 7. Replaying the exact same ticket MUST be rejected with 401 Unauthorized
    let replay_res = tokio_tungstenite::connect_async(&ws_ssh_url).await;
    match replay_res {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status().as_u16(), 401);
        }
        other => panic!("expected HTTP 401 on ticket replay, got: {other:?}"),
    }

    // 8. Wait for SessionStarted frame from operator WS
    let mut session_id: Option<Uuid> = None;
    let start_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < start_deadline {
        if let Ok(Some(Ok(WsMsg::Binary(bin)))) =
            tokio::time::timeout(Duration::from_millis(500), op_ws.next()).await
            && let Ok(TerminalWsFrame::Control(TerminalControlSignal::SessionStarted {
                session_id: sid,
            })) = TerminalWsFrame::decode(&bin)
        {
            session_id = Some(Uuid::parse_str(&sid).expect("valid session UUID"));
            break;
        }
    }
    let session_id = session_id.expect("received SessionStarted control frame");

    // 9. Connect Admin Live Watch WebSocket to the active session
    let mut watch_req = format!("{base_ws}/api/v1/ws/watch/{session_id}")
        .into_client_request()
        .expect("watch ws req");
    watch_req
        .headers_mut()
        .insert("Cookie", raw_cookie.parse().expect("cookie header"));
    let (mut watch_ws, _) = tokio_tungstenite::connect_async(watch_req)
        .await
        .expect("admin Live Watch WS connect");

    // Wait briefly so shell prompt & watcher subscription are settled
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 10. Operator sends resize + command
    let resize_bytes = TerminalWsFrame::Resize {
        cols: 100,
        rows: 30,
    }
    .encode()
    .expect("encode resize");
    op_ws
        .send(WsMsg::Binary(resize_bytes.into()))
        .await
        .expect("send resize");

    let cmd_bytes = TerminalWsFrame::Data(b"echo PICKET_WS_OK && whoami\r".to_vec())
        .encode()
        .expect("encode cmd");
    op_ws
        .send(WsMsg::Binary(cmd_bytes.into()))
        .await
        .expect("send command");

    // 11. Verify BOTH Operator WS and Admin Live Watch WS receive identical target output
    let mut op_output = String::new();
    let mut watch_output = String::new();
    let io_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < io_deadline
        && (!op_output.contains("PICKET_WS_OK") || !watch_output.contains("PICKET_WS_OK"))
    {
        tokio::select! {
            msg = op_ws.next() => {
                if let Some(Ok(WsMsg::Binary(bin))) = msg
                    && let Ok(TerminalWsFrame::Data(data)) = TerminalWsFrame::decode(&bin)
                {
                    op_output.push_str(&String::from_utf8_lossy(&data));
                }
            }
            msg = watch_ws.next() => {
                if let Some(Ok(WsMsg::Binary(bin))) = msg
                    && let Ok(TerminalWsFrame::Data(data)) = TerminalWsFrame::decode(&bin)
                {
                    watch_output.push_str(&String::from_utf8_lossy(&data));
                }
            }
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
    assert!(
        op_output.contains("PICKET_WS_OK"),
        "operator did not receive expected output: {op_output}"
    );
    assert!(
        watch_output.contains("PICKET_WS_OK"),
        "live watcher did not receive mirrored output: {watch_output}"
    );

    // 12. Admin terminates active session via REST API -> PG NOTIFY kill
    client
        .post(format!(
            "{base_http}/api/v1/sessions/{session_id}/terminate"
        ))
        .json(&TerminateSessionRequest {
            reason: "e2e_admin_kill".to_string(),
        })
        .send()
        .await
        .expect("terminate session")
        .error_for_status()
        .expect("terminate 200");

    let mut terminated_received = false;
    let kill_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < kill_deadline {
        match tokio::time::timeout(Duration::from_millis(400), op_ws.next()).await {
            Ok(Some(Ok(WsMsg::Binary(bin)))) => {
                if let Ok(TerminalWsFrame::Control(TerminalControlSignal::SessionTerminated {
                    ..
                })) = TerminalWsFrame::decode(&bin)
                {
                    terminated_received = true;
                    break;
                }
            }
            Ok(Some(Ok(WsMsg::Close(_))) | None) => {
                terminated_received = true;
                break;
            }
            _ => {}
        }
    }
    assert!(
        terminated_received,
        "operator WS did not receive SessionTerminated after admin kill"
    );

    // 13. Wait for async command flush + recording archival, then verify playback & FTS command audit
    tokio::time::sleep(Duration::from_millis(900)).await;

    let cast_stream = client
        .get(format!(
            "{base_http}/api/v1/audit/recordings/{session_id}/stream"
        ))
        .send()
        .await
        .expect("fetch recording stream")
        .error_for_status()
        .expect("recording 200")
        .text()
        .await
        .expect("read cast text");
    assert!(cast_stream.contains("\"version\":2"));
    assert!(cast_stream.contains("PICKET_WS_OK"));

    let cmds: PageResponse<SessionCommandDto> = client
        .get(format!(
            "{base_http}/api/v1/audit/commands?session_id={session_id}"
        ))
        .send()
        .await
        .expect("search commands")
        .error_for_status()
        .expect("commands 200")
        .json()
        .await
        .expect("parse commands");
    assert!(
        cmds.items
            .iter()
            .any(|c| c.command_text.contains("PICKET_WS_OK")),
        "command audit should capture submitted PTY command, got: {:?}",
        cmds.items
    );

    server_task.abort();
}
