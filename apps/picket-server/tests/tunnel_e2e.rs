use std::path::PathBuf;
use std::time::Duration;

use picket_api_types::{
    AgentDto, AgentMode, AgentStatus, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol,
    CreateAgentTokenRequest, CreateAgentTokenResponse, CreateAssetAccountRequest,
    CreateAssetRequest, EnrollAgentRequest, EnrollAgentResponse, LoginRequest, SecretType,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_db::AssetRow;
use picket_server::{AppState, build_router};
use picket_tunnel::{AgentTunnelClientConfig, run_agent_tunnel_once};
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
async fn reverse_tunnel_enrollment_ssh_penetration_cidr_guard_and_revocation() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live reverse tunnel E2E test: .env not present");
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral HTTP port");
    let addr = listener.local_addr().expect("local addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());

    let rec_dir = PathBuf::from(format!("/tmp/picket-tunnel-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("create rec dir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "tunnel-e2e-node".into(),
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

    // Create an isolated admin account for this test run.
    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let admin_user = format!("tunnel_admin_{suffix}");
    let admin_pass = "TunnelAdmin#2026";
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash pw");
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
    .expect("insert test admin");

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
        .expect("http client");

    // 1. Admin login
    client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login")
        .error_for_status()
        .expect("login 200");

    // 2. Create one-time enrollment token restricting agent to 127.0.0.1/32
    let token_resp: CreateAgentTokenResponse = client
        .post(format!("{base_http}/api/v1/agents/tokens"))
        .json(&CreateAgentTokenRequest {
            name_hint: format!("idc-edge-{suffix}"),
            mode: AgentMode::Subnet,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            ttl_mins: 30,
        })
        .send()
        .await
        .expect("create token")
        .error_for_status()
        .expect("create token 200")
        .json()
        .await
        .expect("parse token resp");
    assert!(token_resp.enrollment_token.starts_with("pkt_enroll_"));

    // 3. Enroll agent (unauthenticated call using one-time token)
    let anon = reqwest::Client::new();
    let enrolled: EnrollAgentResponse = anon
        .post(format!("{base_http}/api/v1/agents/enroll"))
        .json(&EnrollAgentRequest {
            enrollment_token: token_resp.enrollment_token.clone(),
            name: format!("idc-edge-{suffix}"),
            version: "0.2.0-test".into(),
        })
        .send()
        .await
        .expect("enroll agent")
        .error_for_status()
        .expect("enroll 200")
        .json()
        .await
        .expect("parse enroll resp");
    assert!(enrolled.auth_token.starts_with("pkt_agt_"));
    assert!(enrolled.cert_pem.contains("BEGIN CERTIFICATE"));

    // Replay of one-time token must fail with 401
    let replay_status = anon
        .post(format!("{base_http}/api/v1/agents/enroll"))
        .json(&EnrollAgentRequest {
            enrollment_token: token_resp.enrollment_token.clone(),
            name: format!("idc-edge-replay-{suffix}"),
            version: "0.2.0-test".into(),
        })
        .send()
        .await
        .expect("replay enroll")
        .status();
    assert_eq!(replay_status, reqwest::StatusCode::UNAUTHORIZED);

    // 4. Start outbound reverse tunnel agent task
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let agent_cfg = AgentTunnelClientConfig {
        server_url: base_http.clone(),
        agent_id: enrolled.agent.id,
        auth_token: enrolled.auth_token.clone(),
        cert_fingerprint: enrolled.agent.cert_fingerprint.clone(),
        version: "0.2.0-test".into(),
        allowed_cidrs: enrolled.agent.allowed_cidrs.clone(),
    };
    let agent_task = tokio::spawn(async move {
        if let Err(err) = run_agent_tunnel_once(&agent_cfg, shutdown_rx).await {
            eprintln!("[tunnel_e2e] run_agent_tunnel_once error: {err}");
        }
    });

    // Wait up to 5s for agent to appear online in registry & REST API
    timeout(Duration::from_secs(5), async {
        while !state.tunnel_registry.is_online(enrolled.agent.id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("agent should come online");

    let agents: Vec<AgentDto> = client
        .get(format!("{base_http}/api/v1/agents"))
        .send()
        .await
        .expect("list agents")
        .error_for_status()
        .expect("list agents 200")
        .json()
        .await
        .expect("parse agents");
    let found = agents
        .iter()
        .find(|a| a.id == enrolled.agent.id)
        .expect("enrolled agent in list");
    assert_eq!(found.status, AgentStatus::Online);

    // 5. Create Vault-mode SSH asset bound to this reverse-tunnel agent pointing to target-ssh:2223
    let asset: AssetDto = client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: format!("tunneled-target-{suffix}"),
            protocol: AssetProtocol::Ssh,
            host: "127.0.0.1".into(),
            port: 2223,
            auth_mode: AssetAuthMode::Vault,
            agent_id: Some(enrolled.agent.id),
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: Default::default(),
        })
        .send()
        .await
        .expect("create tunneled asset")
        .error_for_status()
        .expect("create asset 200")
        .json()
        .await
        .expect("parse asset");
    assert_eq!(asset.agent_id, Some(enrolled.agent.id));

    let account: picket_api_types::AssetAccountDto = client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "ops".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("picket_target_pass".into()),
        })
        .send()
        .await
        .expect("create account")
        .error_for_status()
        .expect("create account 200")
        .json()
        .await
        .expect("parse account");

    // 6. Connect & execute `whoami` over SSH strictly through the reverse tunnel!
    let asset_row = sqlx::query_as::<_, AssetRow>("SELECT * FROM assets WHERE id = $1")
        .bind(asset.id)
        .fetch_one(&state.pool)
        .await
        .expect("fetch asset row");
    let account_row = state
        .repo
        .find_asset_account_by_id(account.id)
        .await
        .expect("fetch account row")
        .expect("account exists");

    let handle = state
        .upstream
        .connect_and_authenticate(new_id_v7(), "admin", &asset_row, &account_row, false)
        .await
        .expect("connect SSH over reverse tunnel");

    let mut ch = handle
        .channel_open_session()
        .await
        .expect("open session channel");
    ch.exec(true, "whoami").await.expect("exec whoami");
    let mut stdout = String::new();
    while let Some(msg) = ch.wait().await {
        if let russh::ChannelMsg::Data { data } = msg {
            stdout.push_str(&String::from_utf8_lossy(&data));
        }
    }
    assert_eq!(stdout.trim(), "ops");

    // 7. Security test: dialing an IP outside allowed_cidrs (10.255.255.1) MUST be rejected with cidr_not_allowed!
    let blocked_err = state
        .tunnel_registry
        .open_tcp_stream(enrolled.agent.id, "10.255.255.1", 22, new_id_v7())
        .await
        .expect_err("unauthorized CIDR must be rejected");
    assert!(
        blocked_err.to_string().contains("cidr_not_allowed"),
        "expected cidr_not_allowed error, got: {blocked_err}"
    );

    // 8. Revoke agent -> active tunnel disconnects immediately
    client
        .delete(format!("{base_http}/api/v1/agents/{}", enrolled.agent.id))
        .send()
        .await
        .expect("revoke agent")
        .error_for_status()
        .expect("revoke 204");

    assert!(!state.tunnel_registry.is_online(enrolled.agent.id));
    let after_revoke = state
        .tunnel_registry
        .open_tcp_stream(enrolled.agent.id, "127.0.0.1", 2223, new_id_v7())
        .await;
    assert!(after_revoke.is_err());

    let _ = shutdown_tx.send(true);
    let _ = timeout(Duration::from_secs(2), agent_task).await;
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
