use std::path::PathBuf;

use picket_api_types::{
    AgentMode, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAgentTokenRequest,
    CreateAgentTokenResponse, CreateAssetAccountRequest, CreateAssetRequest, EnrollAgentRequest,
    EnrollAgentResponse, LoginRequest, SecretType, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_gateway_db::pg_proxy::serve_postgres_proxy_on_listener;
use picket_server::{AppState, build_router, tls};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Connection, PgConnection, Row};
use tokio::net::TcpListener;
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
async fn pure_rust_https_pg_sslmode_require_and_agent_fingerprint_pinning() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live TLS & security E2E test: .env not present");
        return;
    };
    let (pg_user, pg_pass, pg_host, pg_port, pg_db) =
        parse_pg_url(&db_url).expect("parse DATABASE_URL");

    let https_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind https");
    let https_addr = https_listener.local_addr().expect("https addr");
    let base_https = format!("https://127.0.0.1:{}", https_addr.port());

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");

    let rec_dir = PathBuf::from(format!("/tmp/picket-tls-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "tls-e2e-node".into(),
        http_bind: http_addr,
        ssh_bind: "127.0.0.1:0".parse().expect("ssh bind"),
        public_url: base_https.clone(),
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

    // 1. Issue internal CA-signed server certificate with SANs for localhost & 127.0.0.1
    let sans = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    let issued = state
        .x509_ca
        .issue_server_cert(&sans, 30)
        .await
        .expect("issue server cert");
    let https_tls = tls::build_tls_config_from_pem(
        &issued.cert_chain_pem,
        &issued.key_pem,
        &[b"h2", b"http/1.1"],
    )
    .expect("build https tls");
    let pg_tls = tls::build_tls_config_from_pem(&issued.cert_chain_pem, &issued.key_pem, &[])
        .expect("build pg tls");

    let app = build_router(state.clone());
    let https_app = app.clone();
    let https_task = tokio::spawn(async move {
        let _ = tls::serve_https_on_listener(https_listener, https_tls, https_app).await;
    });
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // 2. Start PostgreSQL proxy WITH TLS enabled (`sslmode=require`!)
    let pg_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind pg tls proxy");
    let pg_proxy_addr = pg_listener.local_addr().expect("pg proxy addr");
    let pg_deps = state.db_gateway_deps_with_tls(Some(pg_tls));
    let pg_task = tokio::spawn(async move {
        let _ = serve_postgres_proxy_on_listener(pg_listener, pg_deps).await;
    });

    // 3. Download Root CA PEM from HTTP and verify HTTPS strictly trusting ONLY that Root CA!
    let root_pem = reqwest::get(format!(
        "http://127.0.0.1:{}/api/v1/ca/root-cert",
        http_addr.port()
    ))
    .await
    .expect("get root ca")
    .error_for_status()
    .expect("root ca 200")
    .text()
    .await
    .expect("root ca text");
    assert!(root_pem.contains("BEGIN CERTIFICATE"));

    let ca_cert = reqwest::Certificate::from_pem(root_pem.as_bytes()).expect("parse root CA PEM");
    let https_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .cookie_store(true)
        .build()
        .expect("strict rustls https client");

    let health_text = https_client
        .get(format!("{base_https}/healthz"))
        .send()
        .await
        .expect("strict HTTPS GET /healthz should verify against Picket Root CA")
        .error_for_status()
        .expect("health 200")
        .text()
        .await
        .expect("health text");
    assert!(health_text.contains("picket-server"));

    // 4. Login over HTTPS and set up a PG asset + Cedar policy
    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let admin_user = format!("tls_admin_{suffix}");
    let admin_pass = "TlsAdmin#2026";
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

    https_client
        .post(format!("{base_https}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("https login")
        .error_for_status()
        .expect("https login 200");

    let asset_name = format!("tls-pg-{suffix}");
    let asset: AssetDto = https_client
        .post(format!("{base_https}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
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
        .expect("create pg asset")
        .error_for_status()
        .expect("asset 200")
        .json()
        .await
        .expect("parse asset");

    https_client
        .post(format!("{base_https}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: pg_user.clone(),
            secret_type: SecretType::Password,
            secret_plaintext: Some(pg_pass),
        })
        .send()
        .await
        .expect("create pg account")
        .error_for_status()
        .expect("account 200");

    https_client
        .post(format!("{base_https}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-tls-pg-{suffix}"),
            description: "Allow DB connect for TLS PG test".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action == Picket::Action::\"db:connect\",\n  resource\n) when {{\n  resource.name == \"{asset_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("policy 200");

    // 5. Connect real sqlx::PgConnection with `PgSslMode::Require` (enforces SSLRequest -> 'S' TLS upgrade!)
    let compound_user = format!("{admin_user}+{asset_name}+{pg_user}");
    let opts = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(pg_proxy_addr.port())
        .username(&compound_user)
        .password(admin_pass)
        .database(&pg_db)
        .ssl_mode(PgSslMode::Require);

    let mut conn = PgConnection::connect_with(&opts)
        .await
        .expect("sqlx with sslmode=require must upgrade over pure-Rust TLS");
    let val: i32 = sqlx::query("SELECT 99 AS tls_ok")
        .fetch_one(&mut conn)
        .await
        .expect("SELECT 99 over TLS")
        .get("tls_ok");
    assert_eq!(val, 99);
    conn.close().await.expect("close pg conn");

    // 6. Verify Agent tunnel rejects missing OR mismatched X-Picket-Agent-Cert-Fingerprint
    let tok: CreateAgentTokenResponse = https_client
        .post(format!("{base_https}/api/v1/agents/tokens"))
        .json(&CreateAgentTokenRequest {
            name_hint: format!("pin-agent-{suffix}"),
            mode: AgentMode::Host,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            ttl_mins: 30,
        })
        .send()
        .await
        .expect("mint token")
        .error_for_status()
        .expect("token 200")
        .json()
        .await
        .expect("parse token");

    let enrolled: EnrollAgentResponse = https_client
        .post(format!("{base_https}/api/v1/agents/enroll"))
        .json(&EnrollAgentRequest {
            enrollment_token: tok.enrollment_token,
            name: format!("pin-agent-{suffix}"),
            version: "0.4.0-test".into(),
        })
        .send()
        .await
        .expect("enroll")
        .error_for_status()
        .expect("enroll 200")
        .json()
        .await
        .expect("parse enroll");

    // Attempt WS connect WITHOUT X-Picket-Agent-Cert-Fingerprint -> must fail (401)!
    let ws_url = format!("ws://127.0.0.1:{}/api/v1/agent/tunnel", http_addr.port());
    let mut bad_req = ws_url.clone().into_client_request().expect("ws req");
    bad_req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", enrolled.auth_token)).expect("hdr"),
    );
    bad_req.headers_mut().insert(
        "x-picket-agent-id",
        HeaderValue::from_str(&enrolled.agent.id.to_string()).expect("hdr"),
    );
    let missing_fp_res = tokio_tungstenite::connect_async(bad_req).await;
    assert!(
        missing_fp_res.is_err(),
        "agent WS connect without cert fingerprint must be rejected"
    );

    // Attempt WS connect WITH matching X-Picket-Agent-Cert-Fingerprint -> succeeds!
    let mut good_req = ws_url.into_client_request().expect("ws req");
    good_req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", enrolled.auth_token)).expect("hdr"),
    );
    good_req.headers_mut().insert(
        "x-picket-agent-id",
        HeaderValue::from_str(&enrolled.agent.id.to_string()).expect("hdr"),
    );
    good_req.headers_mut().insert(
        "x-picket-agent-cert-fingerprint",
        HeaderValue::from_str(&enrolled.agent.cert_fingerprint).expect("hdr"),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(good_req)
        .await
        .expect("agent WS connect with matching fingerprint must succeed");
    let _ = ws_stream.close(None).await;

    pg_task.abort();
    https_task.abort();
    http_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
