use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use picket_api_types::{
    AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, LoginRequest, SecretType, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_gateway_rdp::x224::{PROTOCOL_SSL, encode_x224_connection_confirm, read_tpkt_frame};
use picket_gateway_rdp::{RdpClientEvent, RdpServerEvent};
use picket_server::{AppState, build_router};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

fn load_env_var(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key)
        && !v.is_empty()
    {
        return Some(v);
    }
    let env_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    let content = std::fs::read_to_string(env_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(&format!("{key}=")) {
            let trimmed = rest.trim().trim_matches('"');
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[tokio::test]
async fn rdp_gateway_cedar_x224_handshake_ws_bridge_and_audit() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live RDP gateway E2E test: .env not present");
        return;
    };

    // Start in-process mock RDP X.224 server on 127.0.0.1:0
    let mock_rdp_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock rdp");
    let mock_rdp_port = mock_rdp_listener.local_addr().expect("rdp addr").port();
    let mock_rdp_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = mock_rdp_listener.accept().await {
            let cr = read_tpkt_frame(&mut sock).await.expect("read X.224 CR");
            assert_eq!(cr[5], 0xE0, "expected X.224 Connection Request");
            let cc = encode_x224_connection_confirm(PROTOCOL_SSL);
            sock.write_all(&cc).await.expect("write X.224 CC");
            sock.flush().await.expect("flush CC");
            // Keep socket open briefly so WS events can be exchanged
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-rdp-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "rdp-e2e-node".into(),
        http_bind: addr,
        ssh_bind: "127.0.0.1:0".parse().expect("ssh bind"),
        public_url: base.clone(),
        database_url: Some(db_url),
        master_key: Some(MasterKey::from_hex(&master_hex).expect("master key")),
        init_admin_user: "admin".into(),
        init_admin_password: Some("PicketDevAdmin#2026".into()),
        session_idle_timeout_secs: 3600,
        oidc: None,
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
    };

    let state = AppState::init(&cfg).await.expect("init AppState");
    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let admin_user = format!("rdp_admin_{suffix}");
    let admin_pass = "RdpAdmin#2026";
    let admin_id = new_id_v7();
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash");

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
    .expect("insert admin");

    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("client");
    let login_resp = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login");
    let session_cookie = login_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            s.split(';')
                .next()
                .filter(|p| p.starts_with("picket_session="))
        })
        .expect("session cookie")
        .to_owned();
    assert!(login_resp.status().is_success());

    // 1. Register Windows RDP asset + Vault-sealed Administrator password
    let asset_name = format!("win-jump-{suffix}");
    let mut tags = std::collections::BTreeMap::new();
    tags.insert("rdp_mode".into(), "x224".into());
    let asset: AssetDto = client
        .post(format!("{base}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
            protocol: AssetProtocol::Rdp,
            host: "127.0.0.1".into(),
            port: mock_rdp_port,
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags,
        })
        .send()
        .await
        .expect("create rdp asset")
        .error_for_status()
        .expect("rdp asset 200")
        .json()
        .await
        .expect("parse asset");

    let account: AssetAccountDto = client
        .post(format!("{base}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "Administrator".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("WinVaultPass#2026".into()),
        })
        .send()
        .await
        .expect("create rdp account")
        .error_for_status()
        .expect("account 200")
        .json()
        .await
        .expect("parse account");

    // 2. Without Cedar `rdp:connect` policy, WS upgrade must be denied!
    let ws_url = format!(
        "ws://127.0.0.1:{}/api/v1/ws/rdp/{}/{}?width=1440&height=900",
        addr.port(),
        asset.id,
        account.id
    );
    let mut denied_req = ws_url.clone().into_client_request().expect("ws req");
    denied_req.headers_mut().insert(
        "cookie",
        HeaderValue::from_str(&session_cookie).expect("cookie"),
    );
    assert!(
        tokio_tungstenite::connect_async(denied_req).await.is_err(),
        "RDP WS without rdp:connect policy must be rejected"
    );

    // 3. Grant Cedar `rdp:connect` policy
    client
        .post(format!("{base}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-rdp-{suffix}"),
            description: "Allow RDP desktop access".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action == Picket::Action::\"rdp:connect\",\n  resource\n) when {{\n  resource.name == \"{asset_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("policy")
        .error_for_status()
        .expect("policy 200");

    // 4. Connect WebSocket -> verify X.224 handshake completes and Connected + FrameTile events arrive
    let mut ok_req = ws_url.into_client_request().expect("ws req");
    ok_req.headers_mut().insert(
        "cookie",
        HeaderValue::from_str(&session_cookie).expect("cookie"),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ok_req)
        .await
        .expect("authorized RDP WS connect must succeed");

    let first = ws_stream.next().await.expect("first msg").expect("ws ok");
    let TungMsg::Text(txt) = first else {
        panic!("expected Connected JSON event, got {first:?}");
    };
    let ev: RdpServerEvent = serde_json::from_str(&txt).expect("parse RdpServerEvent");
    let session_id = match ev {
        RdpServerEvent::Connected {
            session_id,
            asset_name: name,
            negotiated_protocol,
            width,
            height,
            ..
        } => {
            assert_eq!(name, asset_name);
            assert_eq!(negotiated_protocol, "tls");
            assert_eq!(width, 1440);
            assert_eq!(height, 900);
            session_id
        }
        other => panic!("expected Connected event, got {other:?}"),
    };

    // Initial graphical PNG FrameTile must arrive
    let tile_msg = ws_stream.next().await.expect("tile msg").expect("ws ok");
    let TungMsg::Text(tile_txt) = tile_msg else {
        panic!("expected FrameTile JSON event");
    };
    let tile: RdpServerEvent = serde_json::from_str(&tile_txt).expect("parse FrameTile");
    match tile {
        RdpServerEvent::FrameTile {
            width,
            height,
            png_base64,
            ..
        } => {
            assert_eq!(width, 64);
            assert_eq!(height, 36);
            assert!(!png_base64.is_empty());
        }
        other => panic!("expected FrameTile event, got {other:?}"),
    }

    // 5. Send a keyboard event and verify InputAck
    let key_ev = serde_json::to_string(&RdpClientEvent::KeyEvent {
        code: "KeyA".into(),
        down: true,
    })
    .expect("json");
    ws_stream
        .send(TungMsg::Text(key_ev.into()))
        .await
        .expect("send key");

    let ack_msg = ws_stream.next().await.expect("ack msg").expect("ws ok");
    let TungMsg::Text(ack_txt) = ack_msg else {
        panic!("expected InputAck JSON");
    };
    let ack: RdpServerEvent = serde_json::from_str(&ack_txt).expect("parse ack");
    assert!(matches!(ack, RdpServerEvent::InputAck { seq: 1, .. }));

    // 6. Disconnect cleanly & verify session audit row + graphical recording replay API
    let _ = ws_stream
        .send(TungMsg::Text(
            serde_json::to_string(&RdpClientEvent::Disconnect)
                .expect("json")
                .into(),
        ))
        .await;
    let _ = ws_stream.close(None).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let rdp_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE asset_id = $1 AND protocol = 'rdp'",
    )
    .bind(asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("query rdp sessions");
    assert_eq!(rdp_sessions, 1);

    let frames: Vec<picket_gateway_rdp::recorder::RdpRecordedFrame> = client
        .get(format!(
            "{base}/api/v1/audit/recordings/{session_id}/rdp-frames"
        ))
        .send()
        .await
        .expect("fetch rdp frames")
        .error_for_status()
        .expect("rdp frames 200")
        .json()
        .await
        .expect("parse rdp frames");
    assert!(
        !frames.is_empty(),
        "RDP session must archive at least one SHA-256 verified PNG frame tile"
    );
    assert_eq!(frames[0].width, 64);
    assert_eq!(frames[0].height, 36);

    mock_rdp_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
