use std::path::PathBuf;

use axum::Router;
use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use picket_api_types::{
    AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, K8sPodSummaryDto, LoginRequest, SecretType, TerminalWsFrame,
    UpsertPolicyRequest, WebSqlQueryRequest, WebSqlQueryResponse,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_server::{AppState, build_router};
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

fn parse_pg_url(url: &str) -> Option<(String, String, String, u16, String)> {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))?;
    let (creds, host_db) = rest.split_once('@')?;
    let (user, pass) = creds.split_once(':')?;
    let (host_port, db_raw) = host_db.split_once('/')?;
    let db = db_raw.split('?').next().unwrap_or(db_raw);
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (host_port, 5432),
    };
    Some((
        user.to_owned(),
        pass.to_owned(),
        host.to_owned(),
        port,
        db.to_owned(),
    ))
}

#[tokio::test]
async fn web_sql_scrubbing_guard_and_k8s_pod_exec_e2e() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live Web SQL & K8s Exec E2E test: .env not present");
        return;
    };
    let (pg_user, pg_pass, pg_host, pg_port, pg_db) =
        parse_pg_url(&db_url).expect("parse DATABASE_URL");

    const MOCK_SA_TOKEN: &str = "k8s-exec-sa-token-secret-12345";

    // Mock Kubernetes API server supporting Pod list + v4.channel.k8s.io WebSocket exec
    let mock_k8s_app = Router::new()
        .route(
            "/api/v1/namespaces/default/pods",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth != format!("Bearer {MOCK_SA_TOKEN}") {
                    return (StatusCode::UNAUTHORIZED, "{}");
                }
                (
                    StatusCode::OK,
                    r#"{"items":[{"metadata":{"name":"gpu-pod-1","namespace":"default"},"status":{"phase":"Running"},"spec":{"containers":[{"name":"trainer"}]}}]}"#,
                )
            }),
        )
        .route(
            "/api/v1/namespaces/default/pods/gpu-pod-1/exec",
            get(|headers: HeaderMap, ws: WebSocketUpgrade| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth != format!("Bearer {MOCK_SA_TOKEN}") {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                ws.protocols(["v4.channel.k8s.io"])
                    .on_upgrade(|mut sock| async move {
                        while let Some(Ok(AxumWsMsg::Binary(bin))) = sock.recv().await {
                            if bin.first() == Some(&0x00) {
                                // Echo stdin on Kubernetes stdout channel 0x01
                                let mut out = vec![0x01];
                                out.extend_from_slice(b"pod-out:");
                                out.extend_from_slice(&bin[1..]);
                                let _ = sock.send(AxumWsMsg::Binary(out.into())).await;
                                break;
                            }
                        }
                    })
            }),
        );

    let mock_k8s_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind k8s");
    let mock_k8s_port = mock_k8s_listener.local_addr().expect("k8s addr").port();
    let mock_k8s_task = tokio::spawn(async move {
        let _ = axum::serve(mock_k8s_listener, mock_k8s_app).await;
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-websql-k8s-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "websql-e2e-node".into(),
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
    let admin_user = format!("wb_admin_{suffix}");
    let admin_pass = "WbAdmin#2026";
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

    // 1. Setup PostgreSQL asset + Vault password + Cedar `db:query` policy
    let pg_name = format!("websql-pg-{suffix}");
    let pg_asset: AssetDto = client
        .post(format!("{base}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: pg_name.clone(),
            protocol: AssetProtocol::Postgres,
            host: pg_host,
            port: pg_port,
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: Default::default(),
        })
        .send()
        .await
        .expect("create pg")
        .error_for_status()
        .expect("pg 200")
        .json()
        .await
        .expect("parse pg");

    let pg_acc: AssetAccountDto = client
        .post(format!("{base}/api/v1/assets/{}/accounts", pg_asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: pg_user,
            secret_type: SecretType::Password,
            secret_plaintext: Some(pg_pass),
        })
        .send()
        .await
        .expect("create pg acc")
        .error_for_status()
        .expect("pg acc 200")
        .json()
        .await
        .expect("parse pg acc");

    client
        .post(format!("{base}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-websql-{suffix}"),
            description: "Allow Web SQL db:query".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action == Picket::Action::\"db:query\",\n  resource\n) when {{\n  resource.name == \"{pg_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("policy")
        .error_for_status()
        .expect("policy 200");

    // 2. Run Web SQL SELECT verifying dynamic columns + automatic secret scrubbing!
    let q_resp: WebSqlQueryResponse = client
        .post(format!(
            "{base}/api/v1/db/{}/{}/query",
            pg_asset.id, pg_acc.id
        ))
        .json(&WebSqlQueryRequest {
            sql: "SELECT 'ok' AS status, 'PGPASSWORD=UltraSecret999' AS env_val, 42 AS num".into(),
            database: Some(pg_db.clone()),
            max_rows: Some(50),
        })
        .send()
        .await
        .expect("web sql")
        .error_for_status()
        .expect("web sql 200")
        .json()
        .await
        .expect("parse web sql");

    assert_eq!(q_resp.columns, vec!["status", "env_val", "num"]);
    assert_eq!(q_resp.row_count, 1);
    assert!(q_resp.scrubbed);
    assert_eq!(q_resp.rows[0][0], "ok");
    assert!(
        !q_resp.rows[0][1].contains("UltraSecret999") && q_resp.rows[0][1].contains("[REDACTED]"),
        "expected scrubbed secret in Web SQL output, got: {}",
        q_resp.rows[0][1]
    );
    assert_eq!(q_resp.rows[0][2], "42");

    // 3. Verify destructive SQL is blocked by SqlRiskGuard with HTTP 403!
    let blocked = client
        .post(format!(
            "{base}/api/v1/db/{}/{}/query",
            pg_asset.id, pg_acc.id
        ))
        .json(&WebSqlQueryRequest {
            sql: "DROP TABLE users".into(),
            database: Some(pg_db),
            max_rows: Some(50),
        })
        .send()
        .await
        .expect("blocked web sql");
    assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Setup K8s asset + Vault SA BearerToken + Cedar k8s:read/k8s:write
    let k8s_name = format!("exec-k8s-{suffix}");
    let k8s_asset: AssetDto = client
        .post(format!("{base}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: k8s_name.clone(),
            protocol: AssetProtocol::K8s,
            host: "http://127.0.0.1".into(),
            port: mock_k8s_port,
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: Default::default(),
        })
        .send()
        .await
        .expect("create k8s")
        .error_for_status()
        .expect("k8s 200")
        .json()
        .await
        .expect("parse k8s");

    client
        .post(format!("{base}/api/v1/assets/{}/accounts", k8s_asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "exec-sa".into(),
            secret_type: SecretType::BearerToken,
            secret_plaintext: Some(MOCK_SA_TOKEN.into()),
        })
        .send()
        .await
        .expect("create sa")
        .error_for_status()
        .expect("sa 200");

    client
        .post(format!("{base}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-k8s-exec-{suffix}"),
            description: "Allow K8s read and write exec".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action in [Picket::Action::\"k8s:read\", Picket::Action::\"k8s:write\"],\n  resource\n) when {{\n  resource.name == \"{k8s_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("k8s policy")
        .error_for_status()
        .expect("k8s policy 200");

    // 5. List pods via `/api/v1/k8s/{id}/pods`
    let pods: Vec<K8sPodSummaryDto> = client
        .get(format!(
            "{base}/api/v1/k8s/{}/pods?namespace=default",
            k8s_asset.id
        ))
        .send()
        .await
        .expect("list pods")
        .error_for_status()
        .expect("pods 200")
        .json()
        .await
        .expect("parse pods");
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0].name, "gpu-pod-1");
    assert_eq!(pods[0].containers, vec!["trainer"]);

    // 6. Connect WebSocket to `/api/v1/ws/k8s/{id}/exec` and verify bidirectional stdin/stdout bridge!
    let ws_url = format!(
        "ws://127.0.0.1:{}/api/v1/ws/k8s/{}/exec?namespace=default&pod=gpu-pod-1&container=trainer&cmd=/bin/sh",
        addr.port(),
        k8s_asset.id
    );
    let mut ws_req = ws_url.into_client_request().expect("ws req");
    ws_req.headers_mut().insert(
        "cookie",
        HeaderValue::from_str(&session_cookie).expect("cookie hdr"),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("connect k8s exec ws");

    let stdin_frame = TerminalWsFrame::Data(b"uname -a\n".to_vec())
        .encode()
        .expect("encode stdin");
    ws_stream
        .send(TungMsg::Binary(stdin_frame.into()))
        .await
        .expect("send stdin");

    let reply = ws_stream.next().await.expect("ws msg").expect("ws ok");
    let TungMsg::Binary(bin) = reply else {
        panic!("expected binary TerminalWsFrame::Data, got {reply:?}");
    };
    let decoded = TerminalWsFrame::decode(&bin).expect("decode TerminalWsFrame");
    assert_eq!(
        decoded,
        TerminalWsFrame::Data(b"pod-out:uname -a\n".to_vec())
    );
    let _ = ws_stream.close(None).await;

    mock_k8s_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
