//! Phase 5 Step 33 E2E test:
//! 1. Real target remote password rotation (`apply_to_target: true`) against a mock MySQL server
//!    capturing `ALTER USER 'root'@'%' IDENTIFIED BY '...'`, plus atomic rollback when target fails.
//! 2. Rotation schedule CRUD (`POST/GET/DELETE /api/v1/rotation-schedules`).
//! 3. High-risk command `review` rule + live `command_approvals` approve/deny + multi-node zero-Redis
//!    PostgreSQL `LISTEN/NOTIFY` cross-instance broadcast verification (`ControlEvent::CommandApprovalDecided`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use picket_api_types::{
    AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CommandApprovalDto,
    CommandPatternType, CommandRiskAction, CreateAssetAccountRequest, CreateAssetRequest,
    CreateCommandRuleRequest, CreateRotationScheduleRequest, DecideAccessRequestPayload,
    LoginRequest, RotateAccountSecretRequest, RotateAccountSecretResponse, RotationScheduleDto,
    SecretType,
};
use picket_core::{
    ControlEvent, ControlEventBus, MasterKey, NodeRole, PicketConfig, StorageBackendConfig,
};
use picket_db::PgControlEventBus;
use picket_gateway_db::mysql_proxy::{build_mysql_greeting, read_mysql_packet, write_mysql_packet};
use picket_server::{AppState, build_router};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

fn env_or_dotenv(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key)
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    let content = std::fs::read_to_string("../../.env")
        .or_else(|_| std::fs::read_to_string(".env"))
        .ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&format!("{key}=")) {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn test_database_url() -> String {
    env_or_dotenv("DATABASE_URL")
        .unwrap_or_else(|| "postgres://picket:picket_dev_pass@127.0.0.1:5432/picket".to_string())
}

fn test_master_key() -> MasterKey {
    env_or_dotenv("PICKET_MASTER_KEY")
        .and_then(|hex| MasterKey::from_hex(&hex).ok())
        .unwrap_or_else(|| MasterKey::from_bytes([0x53; 32]))
}

async fn spawn_capturing_mysql(
    fail_alter: bool,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mysql");
    let addr = listener.local_addr().expect("mysql addr");
    let queries = Arc::new(Mutex::new(Vec::new()));
    let q_clone = queries.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let qs = q_clone.clone();
            tokio::spawn(async move {
                let greeting = build_mysql_greeting("8.0.36-rotator-mock", 9);
                if write_mysql_packet(&mut sock, 0, &greeting).await.is_err() {
                    return;
                }
                let Ok((seq, _)) = read_mysql_packet(&mut sock).await else {
                    return;
                };
                let _ = write_mysql_packet(&mut sock, seq + 1, &[0, 0, 0, 2, 0, 0, 0]).await;
                while let Ok((q_seq, pkt)) = read_mysql_packet(&mut sock).await {
                    if pkt.first() == Some(&0x01) {
                        break;
                    }
                    if pkt.first() == Some(&0x03) {
                        let sql = String::from_utf8_lossy(&pkt[1..]).to_string();
                        qs.lock().await.push(sql);
                        if fail_alter {
                            let mut err = vec![0xff, 0x45, 0x04, b'#'];
                            err.extend_from_slice(b"42000Access denied for ALTER USER");
                            let _ = write_mysql_packet(&mut sock, q_seq + 1, &err).await;
                        } else {
                            let _ =
                                write_mysql_packet(&mut sock, q_seq + 1, &[0, 0, 0, 2, 0, 0, 0])
                                    .await;
                        }
                    }
                }
            });
        }
    });
    (addr, queries, task)
}

#[tokio::test]
async fn remote_rotation_command_review_and_pg_listen_notify_ha_e2e() {
    let suffix = &Uuid::now_v7().to_string()[..8];
    let rec_dir = std::env::temp_dir().join(format!("picket-s33-{suffix}"));
    let _ = std::fs::create_dir_all(&rec_dir);

    let (ok_mysql_addr, ok_queries, ok_task) = spawn_capturing_mysql(false).await;
    let (fail_mysql_addr, _fail_queries, fail_task) = spawn_capturing_mysql(true).await;

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://{http_addr}");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: format!("picket-s33-{suffix}"),
        public_url: base_http.clone(),
        http_bind: http_addr,
        ssh_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        database_url: Some(test_database_url()),
        master_key: Some(test_master_key()),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: format!("s33admin_{suffix}"),
        init_admin_password: Some("Step33#Pass!".into()),
        session_idle_timeout_secs: 3600,
    };

    let state = AppState::init(&cfg).await.expect("init AppState");
    let admin_user = format!("s33admin_{suffix}");
    let admin_pass = "Step33#Pass!";
    let admin_id = Uuid::now_v7();
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash");
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, status, role) \
         VALUES ($1, $2, $3, $4, 'active', 'admin') ON CONFLICT (username) DO NOTHING",
    )
    .bind(admin_id)
    .bind(&admin_user)
    .bind(format!("{admin_user}@example.com"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("seed admin");

    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("http client");
    http.post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login")
        .error_for_status()
        .expect("200");

    // === 1. Real Target Remote Rotation (MySQL ALTER USER) + Atomic Rollback ===
    let ok_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: format!("s33-mysql-ok-{suffix}"),
            protocol: AssetProtocol::Mysql,
            host: "127.0.0.1".into(),
            port: ok_mysql_addr.port(),
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        })
        .send()
        .await
        .expect("create ok asset")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    let ok_acc: AssetAccountDto = http
        .post(format!(
            "{base_http}/api/v1/assets/{}/accounts",
            ok_asset.id
        ))
        .json(&CreateAssetAccountRequest {
            os_username: "root".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("OldPass#123".into()),
        })
        .send()
        .await
        .expect("create ok acc")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    let rot: RotateAccountSecretResponse = http
        .post(format!(
            "{base_http}/api/v1/assets/{}/accounts/{}/rotate",
            ok_asset.id, ok_acc.id
        ))
        .json(&RotateAccountSecretRequest {
            new_secret: Some("RotatedTarget#2026!".into()),
            apply_to_target: true,
        })
        .send()
        .await
        .expect("remote rotate")
        .error_for_status()
        .expect("rotate 200")
        .json()
        .await
        .expect("rot json");
    assert!(rot.applied_to_target);
    let captured = ok_queries.lock().await.clone();
    assert!(
        captured
            .iter()
            .any(|q| q.contains("ALTER USER 'root'@'%' IDENTIFIED BY 'RotatedTarget#2026!'")),
        "expected target MySQL to receive ALTER USER, got: {captured:?}"
    );
    // Verify Vault committed the new password
    let acc_row = state
        .repo
        .find_asset_account_by_id(ok_acc.id)
        .await
        .expect("find")
        .expect("exists");
    let opened = state
        .vault
        .open_account_secret(
            acc_row.id,
            acc_row.dek_id.expect("dek"),
            acc_row.ciphertext.as_deref().expect("ct"),
            acc_row.nonce.as_deref().expect("nonce"),
        )
        .await
        .expect("open vault");
    assert_eq!(opened.expose_str(), "RotatedTarget#2026!");

    // Negative atomic rollback check: failing target MUST leave Vault password unchanged!
    let fail_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: format!("s33-mysql-fail-{suffix}"),
            protocol: AssetProtocol::Mysql,
            host: "127.0.0.1".into(),
            port: fail_mysql_addr.port(),
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        })
        .send()
        .await
        .expect("create fail asset")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    let fail_acc: AssetAccountDto = http
        .post(format!(
            "{base_http}/api/v1/assets/{}/accounts",
            fail_asset.id
        ))
        .json(&CreateAssetAccountRequest {
            os_username: "root".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("MustStayUnchanged#1".into()),
        })
        .send()
        .await
        .expect("create fail acc")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    let fail_resp = http
        .post(format!(
            "{base_http}/api/v1/assets/{}/accounts/{}/rotate",
            fail_asset.id, fail_acc.id
        ))
        .json(&RotateAccountSecretRequest {
            new_secret: Some("ShouldNotCommit#99".into()),
            apply_to_target: true,
        })
        .send()
        .await
        .expect("fail rotate req");
    assert!(!fail_resp.status().is_success());

    let fail_row = state
        .repo
        .find_asset_account_by_id(fail_acc.id)
        .await
        .expect("find")
        .expect("exists");
    let unchanged = state
        .vault
        .open_account_secret(
            fail_row.id,
            fail_row.dek_id.expect("dek"),
            fail_row.ciphertext.as_deref().expect("ct"),
            fail_row.nonce.as_deref().expect("nonce"),
        )
        .await
        .expect("open vault");
    assert_eq!(unchanged.expose_str(), "MustStayUnchanged#1");

    // === 2. Rotation Schedule CRUD ===
    let sched: RotationScheduleDto = http
        .post(format!("{base_http}/api/v1/rotation-schedules"))
        .json(&CreateRotationScheduleRequest {
            asset_id: ok_asset.id,
            asset_account_id: ok_acc.id,
            interval_hours: 24,
            apply_to_target: true,
        })
        .send()
        .await
        .expect("create schedule")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("sched json");
    assert_eq!(sched.interval_hours, 24);
    let sched_list: Vec<RotationScheduleDto> = http
        .get(format!("{base_http}/api/v1/rotation-schedules"))
        .send()
        .await
        .expect("list sched")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("list json");
    assert!(sched_list.iter().any(|s| s.id == sched.id));

    // === 3. Command Risk Rule `review` + Cross-Node PG LISTEN/NOTIFY Command Approval ===
    http.post(format!("{base_http}/api/v1/command-rules"))
        .json(&CreateCommandRuleRequest {
            name: format!("s33-review-rule-{suffix}"),
            pattern_type: CommandPatternType::Prefix,
            pattern: "systemctl restart".into(),
            action: CommandRiskAction::Review,
            is_enabled: true,
        })
        .send()
        .await
        .expect("create review rule")
        .error_for_status()
        .expect("200");

    // Spin up a SECOND independent PgControlEventBus simulating a separate HA picket-server replica!
    let peer_bus = PgControlEventBus::start(state.pool.clone(), 32)
        .await
        .expect("peer PG event bus");
    let mut peer_rx = peer_bus.subscribe();

    let approval_id = Uuid::now_v7();
    let user_row = state
        .repo
        .find_user_by_username(&admin_user)
        .await
        .expect("find user")
        .expect("exists");
    sqlx::query(
        "INSERT INTO command_approvals \
         (id, session_id, user_id, asset_id, rule_name, command_text, status, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', NOW() + INTERVAL '5 minutes')",
    )
    .bind(approval_id)
    .bind(Uuid::now_v7())
    .bind(user_row.id)
    .bind(ok_asset.id)
    .bind(format!("s33-review-rule-{suffix}"))
    .bind("systemctl restart nginx")
    .execute(&state.pool)
    .await
    .expect("seed command approval");

    let pending: Vec<CommandApprovalDto> = http
        .get(format!(
            "{base_http}/api/v1/command-approvals?status=pending"
        ))
        .send()
        .await
        .expect("list approvals")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("approvals json");
    assert!(pending.iter().any(|a| a.id == approval_id));

    let approved_dto: CommandApprovalDto = http
        .post(format!(
            "{base_http}/api/v1/command-approvals/{approval_id}/approve"
        ))
        .json(&DecideAccessRequestPayload {
            note: "CHG-2026-01 approved".into(),
        })
        .send()
        .await
        .expect("approve cmd")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("dto");
    assert_eq!(approved_dto.status, "approved");

    // Peer HA node MUST receive CommandApprovalDecided via PostgreSQL LISTEN/NOTIFY (zero Redis!)
    let received = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ControlEvent::CommandApprovalDecided {
                approval_id: ev_id,
                approved,
                decided_by,
                ..
            }) = peer_rx.recv().await
                && ev_id == approval_id
            {
                return (approved, decided_by);
            }
        }
    })
    .await
    .expect("peer node must receive PG LISTEN/NOTIFY approval event");
    assert!(received.0);
    assert_eq!(received.1, admin_user);

    // Cleanup schedule
    http.delete(format!(
        "{base_http}/api/v1/rotation-schedules/{}",
        sched.id
    ))
    .send()
    .await
    .expect("del sched")
    .error_for_status()
    .expect("204");

    ok_task.abort();
    fail_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
