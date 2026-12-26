use std::sync::Arc;
use std::time::{Duration, Instant};

use picket_audit::{AsyncCommandWriter, CommandRiskMatcher, RecordingStore};
use picket_ca::SshCaService;
use picket_core::{ControlEvent, ControlEventBus, MasterKey, StorageBackendConfig, new_id_v7};
use picket_db::{PgControlEventBus, PicketRepo, connect_pool, run_migrations};
use picket_gateway_ssh::{
    ActiveSessionRegistry, SshGatewayDeps, SshGatewayServer, UpstreamConnector,
};
use picket_iam::{IamService, ensure_bootstrap_admin};
use picket_policy::PolicyEvaluator;
use picket_vault::VaultService;
use russh::ChannelMsg;
use russh::client::{self, AuthResult};
use russh::keys::PublicKeyOrCertificate;
use tokio::net::TcpListener;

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
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[tokio::test]
async fn native_ssh_gateway_ca_vault_command_block_and_pg_notify_kill_e2e() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live SSH gateway E2E test: .env missing");
        return;
    };

    let pool = connect_pool(&db_url).await.expect("connect PG");
    run_migrations(&pool).await.expect("run migrations");
    let master_key = Arc::new(MasterKey::from_hex(&master_hex).expect("parse master key"));
    let vault = VaultService::init(pool.clone(), master_key)
        .await
        .expect("init vault");
    let ssh_ca = SshCaService::init(&pool, &vault)
        .await
        .expect("init ssh ca");

    // Ensure target-ssh trusts our active SSH User CA public key
    let ca_pub_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.dev-data/ca/picket_user_ca.pub");
    std::fs::write(
        &ca_pub_path,
        format!("{}\n", ssh_ca.user_ca_public_key().await),
    )
    .expect("write target CA pubkey");

    // Seed bootstrap admin/policies/rules if needed + isolated E2E test admin user & target assets
    let _ = ensure_bootstrap_admin(&pool, "admin", Some("AdminPass#2026")).await;

    let run_id = new_id_v7();
    let hex_id = run_id.simple().to_string();
    let suffix = &hex_id[hex_id.len() - 10..];

    let test_user_id = new_id_v7();
    let test_username = format!("gwuser_{suffix}");
    let test_pw = "GatewayTest#2026";
    let pw_hash = picket_iam::hash_password(test_pw).expect("hash pw");
    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(test_user_id)
    .bind(&test_username)
    .bind(format!("{test_username}@picket.test"))
    .bind(&pw_hash)
    .execute(&pool)
    .await
    .expect("insert gw test user");

    sqlx::query(
        "INSERT INTO user_groups (id, name, description) \
         VALUES ($1, 'admins', 'Platform super administrators') \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(new_id_v7())
    .execute(&pool)
    .await
    .expect("ensure admins group");

    let admins_group_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM user_groups WHERE name = 'admins'")
            .fetch_one(&pool)
            .await
            .expect("admins group exists");
    sqlx::query(
        "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(admins_group_id)
    .bind(test_user_id)
    .execute(&pool)
    .await
    .expect("add gw user to admins");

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
    .bind(test_user_id)
    .execute(&pool)
    .await
    .expect("ensure bootstrap-admins-access policy");

    sqlx::query(
        "INSERT INTO command_rules (id, name, pattern_type, pattern, action, is_enabled, created_by) \
         VALUES ($1, 'block-rm-rf-root', 'regex', '(^|[;&|]\\s*)(sudo\\s+)?rm\\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive)\\s+/($|\\s|\\*)', 'block', TRUE, $2) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(new_id_v7())
    .bind(test_user_id)
    .execute(&pool)
    .await
    .expect("ensure block-rm-rf-root rule");

    // Create TWO assets pointing to target-ssh:2223: one SSH CA passwordless, one Vault password autofill
    let asset_ca_id = new_id_v7();
    let asset_ca_name = format!("target-ca-{suffix}");
    sqlx::query(
        "INSERT INTO assets (id, name, protocol, host, port, auth_mode, env) \
         VALUES ($1, $2, 'ssh', '127.0.0.1', 2223, 'ssh_ca', 'dev')",
    )
    .bind(asset_ca_id)
    .bind(&asset_ca_name)
    .execute(&pool)
    .await
    .expect("insert CA asset");

    sqlx::query(
        "INSERT INTO asset_accounts (id, asset_id, os_username, secret_type) \
         VALUES ($1, $2, 'ops', 'none_ca')",
    )
    .bind(new_id_v7())
    .bind(asset_ca_id)
    .execute(&pool)
    .await
    .expect("insert CA account");

    let asset_vault_id = new_id_v7();
    let asset_vault_name = format!("target-vault-{suffix}");
    sqlx::query(
        "INSERT INTO assets (id, name, protocol, host, port, auth_mode, env) \
         VALUES ($1, $2, 'ssh', '127.0.0.1', 2223, 'vault', 'dev')",
    )
    .bind(asset_vault_id)
    .bind(&asset_vault_name)
    .execute(&pool)
    .await
    .expect("insert Vault asset");

    let vault_acct_id = new_id_v7();
    let sealed_pw = vault
        .seal_account_secret(vault_acct_id, "picket_target_pass")
        .await
        .expect("seal target password");
    sqlx::query(
        "INSERT INTO asset_accounts (id, asset_id, os_username, secret_type, dek_id, ciphertext, nonce) \
         VALUES ($1, $2, 'ops', 'password', $3, $4, $5)",
    )
    .bind(vault_acct_id)
    .bind(asset_vault_id)
    .bind(sealed_pw.dek_id)
    .bind(sealed_pw.ciphertext)
    .bind(sealed_pw.nonce)
    .execute(&pool)
    .await
    .expect("insert Vault account");

    // Wire up full gateway dependencies and start on ephemeral port 127.0.0.1:0
    let repo = PicketRepo::new(pool.clone());
    let bus: Arc<dyn ControlEventBus> = Arc::new(
        PgControlEventBus::start(pool.clone(), 64)
            .await
            .expect("start PG event bus"),
    );
    let iam = IamService::new(repo.clone(), vault.clone(), 1800);
    let policy = PolicyEvaluator::new(repo.clone(), bus.clone()).expect("init policy");
    let risk_matcher = CommandRiskMatcher::new(repo.clone(), bus.clone())
        .await
        .expect("init risk matcher");
    let command_writer = AsyncCommandWriter::spawn(repo.clone());
    let rec_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.dev-data/recordings")
        .to_string_lossy()
        .to_string();
    let recording_store =
        RecordingStore::from_config(&StorageBackendConfig::Local { dir: rec_dir })
            .expect("init recording store");
    let registry = ActiveSessionRegistry::new(bus.clone());
    let upstream = UpstreamConnector::new(repo.clone(), vault.clone(), ssh_ca.clone());

    let gateway = SshGatewayServer::new(SshGatewayDeps {
        node_id: "test-gw-1".to_string(),
        repo: repo.clone(),
        iam,
        policy,
        ssh_ca,
        upstream,
        risk_matcher,
        command_writer,
        recording_store,
        registry: registry.clone(),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = listener.local_addr().expect("local addr");
    let server_task = tokio::spawn(async move {
        let _ = gateway.serve_listener(&listener).await;
    });

    let client_cfg = Arc::new(client::Config::default());

    // 1. Test Zero-Trust SSH CA mode via exec("whoami")
    let mut handle_ca = client::connect(client_cfg.clone(), gw_addr, AcceptAnyHostKey)
        .await
        .expect("connect to gateway (CA)");
    let auth_ca = handle_ca
        .authenticate_password(format!("{test_username}#{asset_ca_name}#ops"), test_pw)
        .await
        .expect("gateway auth (CA)");
    assert!(matches!(auth_ca, AuthResult::Success));

    let mut exec_ch = handle_ca
        .channel_open_session()
        .await
        .expect("open exec ch");
    exec_ch.exec(true, "whoami").await.expect("exec whoami");
    let mut whoami_out = String::new();
    while let Some(msg) = exec_ch.wait().await {
        if let ChannelMsg::Data { data } = msg {
            whoami_out.push_str(&String::from_utf8_lossy(&data));
        }
    }
    assert!(
        whoami_out.trim() == "ops",
        "expected whoami == 'ops' through SSH CA proxy, got: {whoami_out:?}"
    );

    // 2. Test Exec high-risk command blocking (`rm -rf /`)
    let mut blocked_ch = handle_ca
        .channel_open_session()
        .await
        .expect("open blocked exec ch");
    blocked_ch
        .exec(true, "rm -rf /")
        .await
        .expect("send blocked exec");
    let mut blocked_out = String::new();
    while let Some(msg) = blocked_ch.wait().await {
        if let ChannelMsg::Data { data } = msg {
            blocked_out.push_str(&String::from_utf8_lossy(&data));
        }
    }
    assert!(
        blocked_out.contains("PICKET SECURITY") && blocked_out.contains("blocked"),
        "expected block banner for rm -rf /, got: {blocked_out:?}"
    );
    drop(handle_ca);

    // 3. Test Vault Password Autofill + Interactive PTY Shell + PG NOTIFY <200ms KillSession + Recording archival
    let mut handle_v = client::connect(client_cfg, gw_addr, AcceptAnyHostKey)
        .await
        .expect("connect to gateway (Vault)");
    let auth_v = handle_v
        .authenticate_password(format!("{test_username}+{asset_vault_name}+ops"), test_pw)
        .await
        .expect("gateway auth (Vault)");
    assert!(matches!(auth_v, AuthResult::Success));

    let mut pty_ch = handle_v.channel_open_session().await.expect("open pty ch");
    pty_ch
        .request_pty(true, "xterm-256color", 100, 30, 0, 0, &[])
        .await
        .expect("request pty");
    pty_ch.request_shell(true).await.expect("request shell");
    pty_ch
        .data(&b"echo PICKET_VAULT_OK\r"[..])
        .await
        .expect("send echo");

    let mut pty_out = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !pty_out.contains("PICKET_VAULT_OK") {
        if let Ok(Some(ChannelMsg::Data { data })) =
            tokio::time::timeout(Duration::from_millis(500), pty_ch.wait()).await
        {
            pty_out.push_str(&String::from_utf8_lossy(&data));
        }
    }
    assert!(
        pty_out.contains("PICKET_VAULT_OK"),
        "expected interactive PTY output through Vault proxy, got: {pty_out:?}"
    );

    // Trigger cluster-wide KillSession via PostgreSQL NOTIFY and verify < 500ms disconnect
    let active = registry.list_active();
    let active_sid = active
        .iter()
        .find(|m| m.username == test_username)
        .expect("active session must be registered")
        .session_id;

    let kill_start = Instant::now();
    bus.publish(&ControlEvent::KillSession {
        session_id: active_sid,
        reason: "e2e-kill-verification".to_string(),
    })
    .await
    .expect("publish KillSession via PG NOTIFY");

    let mut saw_termination = false;
    while kill_start.elapsed() < Duration::from_secs(2) {
        match tokio::time::timeout(Duration::from_millis(500), pty_ch.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                let s = String::from_utf8_lossy(&data);
                if s.contains("forcefully terminated") {
                    saw_termination = true;
                }
            }
            Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) => {
                saw_termination = true;
                break;
            }
            _ => {}
        }
    }
    let kill_ms = kill_start.elapsed().as_millis();
    assert!(
        saw_termination,
        "session must close upon PG NOTIFY KillSession"
    );
    assert!(
        kill_ms < 500,
        "kill latency should be sub-500ms, got {kill_ms}ms"
    );

    // Wait briefly for recording archival to finish and verify DB recordings row exists
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rec_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM recordings WHERE session_id = $1")
            .bind(active_sid)
            .fetch_one(&pool)
            .await
            .expect("query recordings");
    assert_eq!(
        rec_count, 1,
        "asciinema .cast.zst recording must be archived to DB & store"
    );

    server_task.abort();
}
