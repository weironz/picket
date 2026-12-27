use std::path::PathBuf;

use chrono::Utc;
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetRequest, LoginRequest, SessionDto,
    SessionRiskSummaryDto,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_db::SessionRow;
use picket_server::{AppState, build_router};
use tokio::net::TcpListener;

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
async fn ai_offline_risk_analyzer_scores_high_risk_scrubs_secrets_and_persists() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live AI audit E2E test: .env not present");
        return;
    };

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://127.0.0.1:{}", http_addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-ai-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "ai-e2e-node".into(),
        http_bind: http_addr,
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
    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let admin_user = format!("ai_auditor_{suffix}");
    let admin_pass = "AiAuditor#2026";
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

    // Create a prod asset and insert a synthetic closed session with risky commands + embedded secrets
    let asset: AssetDto = client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: format!("prod-gpu-{suffix}"),
            protocol: AssetProtocol::Ssh,
            host: "10.99.0.10".into(),
            port: 22,
            auth_mode: AssetAuthMode::SshCa,
            agent_id: None,
            env: AssetEnv::Prod,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: Default::default(),
        })
        .send()
        .await
        .expect("create asset")
        .error_for_status()
        .expect("asset 200")
        .json()
        .await
        .expect("parse asset");

    let session_id = new_id_v7();
    state
        .repo
        .create_session(&SessionRow {
            id: session_id,
            user_id: admin_id,
            principal_type: "human".into(),
            sponsor_user_id: None,
            asset_id: asset.id,
            asset_account_id: None,
            os_username: "ops".into(),
            protocol: "ssh".into(),
            client_source: "web".into(),
            client_ip: "127.0.0.1".into(),
            gateway_node_id: "ai-e2e-node".into(),
            status: "closed".into(),
            ai_risk_summary: None,
            started_at: Utc::now(),
            ended_at: Some(Utc::now()),
            close_reason: Some("normal".into()),
        })
        .await
        .expect("create session");

    let cmds = [
        (
            100i64,
            "pty",
            "PGPASSWORD=UltraSecretPass999 psql postgres://dbadmin:DbPass888@10.0.0.2/prod -c 'SELECT 1'",
            "allow",
        ),
        (
            500i64,
            "pty",
            "sudo cat /etc/shadow && export TOKEN=pkt_mcp_998877665544332211",
            "warn",
        ),
        (
            900i64,
            "pty",
            "rm -rf /var/lib/postgresql --no-preserve-root",
            "block",
        ),
    ];

    for (offset, ch, text, action) in cmds {
        sqlx::query(
            "INSERT INTO session_commands (id, session_id, executed_at, offset_ms, channel_type, command_text, risk_action) \
             VALUES ($1, $2, NOW(), $3, $4, $5, $6)",
        )
        .bind(new_id_v7())
        .bind(session_id)
        .bind(offset)
        .bind(ch)
        .bind(text)
        .bind(action)
        .execute(&state.pool)
        .await
        .expect("insert cmd");
    }

    // Trigger offline AI risk analysis
    let summary: SessionRiskSummaryDto = client
        .post(format!(
            "{base_http}/api/v1/audit/sessions/{session_id}/analyze"
        ))
        .send()
        .await
        .expect("analyze session")
        .error_for_status()
        .expect("analyze 200")
        .json()
        .await
        .expect("parse risk summary");

    assert_eq!(summary.session_id, session_id);
    assert_eq!(summary.scrubbed_command_count, 3);
    assert!(
        summary.risk_score >= 70,
        "expected high/critical score for prod blocked + priv-esc session, got {}",
        summary.risk_score
    );
    assert!(
        summary.risk_level == "high" || summary.risk_level == "critical",
        "unexpected level: {}",
        summary.risk_level
    );
    assert!(!summary.findings.is_empty());

    // Assert ZERO raw secrets leaked into the serialized summary or findings!
    let serialized = serde_json::to_string(&summary).expect("serialize");
    assert!(!serialized.contains("UltraSecretPass999"));
    assert!(!serialized.contains("DbPass888"));
    assert!(!serialized.contains("pkt_mcp_998877665544332211"));
    assert!(serialized.contains("[REDACTED"));

    // Verify GET /api/v1/sessions/{id} returns the persisted `ai_risk_summary`
    let fetched: SessionDto = client
        .get(format!("{base_http}/api/v1/sessions/{session_id}"))
        .send()
        .await
        .expect("get session")
        .error_for_status()
        .expect("get session 200")
        .json()
        .await
        .expect("parse session");
    let persisted = fetched
        .ai_risk_summary
        .expect("ai_risk_summary must be persisted on session");
    assert_eq!(
        persisted
            .get("risk_score")
            .and_then(serde_json::Value::as_u64),
        Some(u64::from(summary.risk_score))
    );

    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
