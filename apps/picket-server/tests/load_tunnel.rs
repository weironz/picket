use std::path::PathBuf;
use std::time::{Duration, Instant};

use picket_api_types::{
    AgentMode, CreateAgentTokenRequest, CreateAgentTokenResponse, EnrollAgentRequest,
    EnrollAgentResponse, LoginRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_server::{AppState, build_router};
use picket_tunnel::{AgentTunnelClientConfig, run_agent_tunnel_once};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::timeout;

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
async fn load_test_100_concurrent_multiplexed_streams_over_single_reverse_tunnel_agent() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping tunnel load test: .env not present");
        return;
    };

    // 1. Local TCP echo backend representing a private-subnet service behind picket-agent
    let echo_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo server");
    let echo_port = echo_listener.local_addr().expect("echo addr").port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Start picket-server
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-load-tunnel-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "load-tunnel-node".into(),
        http_bind: addr,
        ssh_bind: "127.0.0.1:0".parse().expect("ssh bind"),
        public_url: base_http.clone(),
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

    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let admin_user = format!("load_tadmin_{suffix}");
    let admin_pass = "LoadTunnel#2026";
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash");

    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(new_id_v7())
    .bind(&admin_user)
    .bind(format!("{admin_user}@picket.test"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("insert admin");

    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("client");
    client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user,
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login")
        .error_for_status()
        .expect("login 200");

    let token_resp: CreateAgentTokenResponse = client
        .post(format!("{base_http}/api/v1/agents/tokens"))
        .json(&CreateAgentTokenRequest {
            name_hint: format!("load-agent-{suffix}"),
            mode: AgentMode::Host,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            ttl_mins: 15,
        })
        .send()
        .await
        .expect("token")
        .error_for_status()
        .expect("token 200")
        .json()
        .await
        .expect("parse token");

    let enrolled: EnrollAgentResponse = reqwest::Client::new()
        .post(format!("{base_http}/api/v1/agents/enroll"))
        .json(&EnrollAgentRequest {
            enrollment_token: token_resp.enrollment_token,
            name: format!("load-agent-{suffix}"),
            version: "0.2.0-load".into(),
        })
        .send()
        .await
        .expect("enroll")
        .error_for_status()
        .expect("enroll 200")
        .json()
        .await
        .expect("parse enroll");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let agent_cfg = AgentTunnelClientConfig {
        server_url: base_http.clone(),
        agent_id: enrolled.agent.id,
        auth_token: enrolled.auth_token,
        cert_fingerprint: enrolled.agent.cert_fingerprint,
        version: "0.2.0-load".into(),
        allowed_cidrs: enrolled.agent.allowed_cidrs,
    };
    let agent_task = tokio::spawn(async move {
        let _ = run_agent_tunnel_once(&agent_cfg, shutdown_rx).await;
    });

    timeout(Duration::from_secs(5), async {
        while !state.tunnel_registry.is_online(enrolled.agent.id) {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("agent online");

    // 3. Open 100 concurrent bidirectional Yamux streams through this SINGLE agent!
    const CONCURRENCY: usize = 100;
    let started = Instant::now();
    let mut handles = Vec::with_capacity(CONCURRENCY);

    for idx in 0..CONCURRENCY {
        let reg = state.tunnel_registry.clone();
        let aid = enrolled.agent.id;
        handles.push(tokio::spawn(async move {
            let mut stream = reg
                .open_tcp_stream(aid, "127.0.0.1", echo_port, new_id_v7())
                .await
                .expect("open tunneled stream");

            let payload = format!("picket-tunnel-stream-{idx:03}-payload-{}", "X".repeat(512));
            stream
                .write_all(payload.as_bytes())
                .await
                .expect("write payload");
            stream.flush().await.expect("flush payload");

            let mut received = vec![0u8; payload.len()];
            stream
                .read_exact(&mut received)
                .await
                .expect("read echoed payload");
            assert_eq!(received, payload.as_bytes());
            let _ = stream.shutdown().await;
        }));
    }

    for h in handles {
        h.await.expect("concurrent stream task succeeded");
    }
    let elapsed = started.elapsed();
    eprintln!(
        "[load_tunnel] 100 concurrent multiplexed Yamux streams completed in {:.2}s with 0 errors",
        elapsed.as_secs_f64()
    );

    // 4. Clean disconnect & zero lingering registry entries
    let _ = shutdown_tx.send(true);
    let _ = timeout(Duration::from_secs(3), agent_task).await;
    timeout(Duration::from_secs(3), async {
        while state.tunnel_registry.is_online(enrolled.agent.id) {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("agent unregistered cleanly");

    server_task.abort();
    echo_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
