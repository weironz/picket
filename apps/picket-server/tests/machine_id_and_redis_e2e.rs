//! Phase 6 E2E Test:
//! 1. Machine ID (`tbot`) Control Plane & Short-Lived Credential Renewal:
//!    - Admin creates bot (`POST /api/v1/bots`) -> receives `pkt_bot_...` token
//!    - Bot renews credentials (`POST /api/v1/bots/renew`) -> mints valid OpenSSH User Certificate
//!      (cryptographically verified by `state.ssh_ca.verify_client_ssh_cert`) + X.509 mTLS bundle
//!    - Atomic credential writes (`tmp -> rename`, `0600` on Unix)
//!    - Revoking bot (`DELETE /api/v1/bots/{id}`) immediately causes 401 on subsequent renewals
//! 2. Zero-Trust Redis RESP Proxy (`picket-gateway-db::redis_proxy`):
//!    - In-process mock Redis RESP server requiring Vault password
//!    - Redis asset + Vault account + Cedar `db:connect` policy
//!    - `HELLO 2`, pre-auth `-NOAUTH`, 2-arg & 1-arg compound `AUTH`, transparent upstream Vault `AUTH`
//!    - `PING` & `GET foo` succeed while `FLUSHALL` & `CONFIG SET` are blocked by Redis Risk Guard
//!    - Sessions (`protocol='redis'`, `client_source='native_redis'`) & `session_commands` persisted in PostgreSQL

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, CreateMachineBotRequest, CreateMachineBotResponse, LoginRequest,
    MachineBotDto, RenewBotCredentialsRequest, RenewBotCredentialsResponse, SecretType,
    UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_gateway_db::redis_proxy::{
    encode_resp_array, read_resp_command, read_resp_frame_raw, serve_redis_proxy_on_listener,
};
use picket_server::{AppState, build_router};
use russh::keys::{Algorithm, Certificate, PrivateKey};
use sqlx::Row;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

fn env_or_dotenv(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key)
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    let manifest_env = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    let content = std::fs::read_to_string(&manifest_env)
        .or_else(|_| std::fs::read_to_string("../../.env"))
        .or_else(|_| std::fs::read_to_string(".env"))
        .ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&format!("{key}=")) {
            let val = rest.trim().trim_matches('"');
            if !val.is_empty() {
                return Some(val.to_owned());
            }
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
        .unwrap_or_else(|| MasterKey::from_bytes([0x51; 32]))
}

fn write_atomic_0600(path: &std::path::Path, bytes: &[u8]) {
    let parent = path.parent().expect("parent dir");
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("file name");
    let tmp = parent.join(format!(".{fname}.{}.tmp", Uuid::now_v7().simple()));
    std::fs::write(&tmp, bytes).expect("write tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    std::fs::rename(&tmp, path).expect("atomic rename");
}

async fn spawn_mock_redis_server(
    expected_password: String,
    observed_commands: Arc<Mutex<Vec<String>>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock redis");
    let addr = listener.local_addr().expect("mock redis addr");

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let pw = expected_password.clone();
            let log = observed_commands.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut authed = false;

                while let Ok(Some(cmd)) = read_resp_command(&mut reader).await {
                    if cmd.args.is_empty() {
                        continue;
                    }
                    let op = cmd.args[0].to_ascii_uppercase();
                    if let Ok(mut guard) = log.lock() {
                        guard.push(cmd.args.join(" "));
                    }

                    if op == "AUTH" {
                        let supplied = cmd.args.last().map(String::as_str).unwrap_or("");
                        if supplied == pw {
                            authed = true;
                            let _ = write_half.write_all(b"+OK\r\n").await;
                        } else {
                            let _ = write_half
                                .write_all(b"-WRONGPASS invalid upstream redis password\r\n")
                                .await;
                        }
                        let _ = write_half.flush().await;
                        continue;
                    }

                    if !authed {
                        let _ = write_half
                            .write_all(b"-NOAUTH Authentication required.\r\n")
                            .await;
                        let _ = write_half.flush().await;
                        continue;
                    }

                    match op.as_str() {
                        "PING" => {
                            let _ = write_half.write_all(b"+PONG\r\n").await;
                        }
                        "GET" => {
                            let key = cmd.args.get(1).map(String::as_str).unwrap_or("");
                            if key == "foo" {
                                let _ = write_half.write_all(b"$3\r\nbar\r\n").await;
                            } else if key == "secret_key" {
                                let val = "token=sk-1234567890abcdef1234567890abcdef";
                                let reply = format!("${}\r\n{val}\r\n", val.len());
                                let _ = write_half.write_all(reply.as_bytes()).await;
                            } else {
                                let _ = write_half.write_all(b"$-1\r\n").await;
                            }
                        }
                        "QUIT" => {
                            let _ = write_half.write_all(b"+OK\r\n").await;
                            let _ = write_half.flush().await;
                            break;
                        }
                        _ => {
                            let _ = write_half.write_all(b"+OK\r\n").await;
                        }
                    }
                    let _ = write_half.flush().await;
                }
            });
        }
    });

    (addr, handle)
}

#[tokio::test]
async fn machine_id_bot_and_zero_trust_redis_proxy_e2e() {
    let run_hex = Uuid::now_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let rec_dir = std::env::temp_dir().join(format!("picket-p6-rec-{suffix}"));
    let bot_out_dir = std::env::temp_dir().join(format!("picket-p6-bot-{suffix}"));
    std::fs::create_dir_all(&rec_dir).expect("mkdir rec_dir");
    std::fs::create_dir_all(&bot_out_dir).expect("mkdir bot_out_dir");

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://127.0.0.1:{}", http_addr.port());

    let admin_user = format!("p6_admin_{suffix}");
    let admin_pass = "Phase6#Admin2026!";

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: format!("picket-p6-{suffix}"),
        public_url: base_http.clone(),
        http_bind: http_addr,
        ssh_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        database_url: Some(test_database_url()),
        master_key: Some(test_master_key()),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: admin_user.clone(),
        init_admin_password: Some(admin_pass.into()),
        session_idle_timeout_secs: 3600,
    };

    let state = AppState::init(&cfg).await.expect("init AppState");

    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash admin password");
    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin') ON CONFLICT (username) DO NOTHING",
    )
    .bind(new_id_v7())
    .bind(&admin_user)
    .bind(format!("{admin_user}@picket.test"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("seed admin user");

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
        .expect("build reqwest client");

    http.post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("admin login request")
        .error_for_status()
        .expect("admin login 200");

    // =========================================================================
    // PART A: Machine ID (`tbot`) Bot Provisioning, Renewal, Verification & Revocation
    // =========================================================================
    let bot_name = format!("ci-deploy-bot-{suffix}");
    let bot_principal = format!("deploy_{suffix}");

    let created_bot: CreateMachineBotResponse = http
        .post(format!("{base_http}/api/v1/bots"))
        .json(&CreateMachineBotRequest {
            name: bot_name.clone(),
            principal_username: bot_principal.clone(),
            allowed_principals: vec![bot_principal.clone()],
            ttl_secs: 1800,
            expires_in_days: Some(30),
        })
        .send()
        .await
        .expect("create bot request")
        .error_for_status()
        .expect("create bot 200")
        .json()
        .await
        .expect("parse CreateMachineBotResponse");

    assert!(created_bot.bot_token.starts_with("pkt_bot_"));
    assert_eq!(created_bot.bot.name, bot_name);
    assert_eq!(created_bot.bot.principal_username, bot_principal);
    assert_eq!(created_bot.bot.ttl_secs, 1800);

    let listed_bots: Vec<MachineBotDto> = http
        .get(format!("{base_http}/api/v1/bots"))
        .send()
        .await
        .expect("list bots")
        .error_for_status()
        .expect("list bots 200")
        .json()
        .await
        .expect("parse Vec<MachineBotDto>");
    assert!(listed_bots.iter().any(|b| b.id == created_bot.bot.id));

    // Generate Ed25519 keypair and renew short-lived SSH + X.509 credentials via Bearer token
    let mut rng = rand::rng();
    let bot_priv = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen ed25519");
    let bot_pub_openssh = bot_priv
        .public_key()
        .to_openssh()
        .expect("encode bot pubkey");

    let anon_http = reqwest::Client::new();
    let renewed: RenewBotCredentialsResponse = anon_http
        .post(format!("{base_http}/api/v1/bots/renew"))
        .bearer_auth(&created_bot.bot_token)
        .json(&RenewBotCredentialsRequest {
            ssh_public_key: bot_pub_openssh,
            tls_sans: vec!["ci-workload.internal".into(), "127.0.0.1".into()],
        })
        .send()
        .await
        .expect("renew bot credentials")
        .error_for_status()
        .expect("renew 200")
        .json()
        .await
        .expect("parse RenewBotCredentialsResponse");

    assert_eq!(renewed.bot_name, bot_name);
    assert_eq!(renewed.principal, bot_principal);

    // Cryptographically verify the minted OpenSSH User Certificate with Picket's SSH CA!
    let parsed_ssh_cert =
        Certificate::from_openssh(&renewed.ssh_certificate).expect("parse OpenSSH user cert");
    state
        .ssh_ca
        .verify_client_ssh_cert(&parsed_ssh_cert, &bot_principal)
        .await
        .expect("SSH CA must verify bot user certificate");

    // Verify minted X.509 mTLS workload cert, private key, and root CA PEMs
    assert!(renewed.tls_cert_pem.contains("-----BEGIN CERTIFICATE-----"));
    assert!(renewed.tls_key_pem.contains("-----BEGIN PRIVATE KEY-----"));
    assert!(renewed.ca_cert_pem.contains("-----BEGIN CERTIFICATE-----"));
    let ca_fp = picket_ca::pem_cert_sha256_hex(&renewed.ca_cert_pem).expect("valid CA PEM");
    assert_eq!(ca_fp, state.x509_ca.root_ca_fingerprint_sha256().await);

    // Verify atomic credential file persistence with 0600 permissions
    write_atomic_0600(
        &bot_out_dir.join("identity_ed25519-cert.pub"),
        format!("{}\n", renewed.ssh_certificate.trim()).as_bytes(),
    );
    write_atomic_0600(
        &bot_out_dir.join("ssh_ca.pub"),
        format!("{}\n", renewed.ssh_ca_public_key.trim()).as_bytes(),
    );
    write_atomic_0600(
        &bot_out_dir.join("tls.crt"),
        renewed.tls_cert_pem.as_bytes(),
    );
    write_atomic_0600(&bot_out_dir.join("tls.key"), renewed.tls_key_pem.as_bytes());
    write_atomic_0600(&bot_out_dir.join("ca.crt"), renewed.ca_cert_pem.as_bytes());

    assert_eq!(
        std::fs::read_to_string(bot_out_dir.join("identity_ed25519-cert.pub"))
            .expect("read cert")
            .trim(),
        renewed.ssh_certificate.trim()
    );
    assert!(
        std::fs::read_to_string(bot_out_dir.join("tls.crt"))
            .expect("read tls.crt")
            .contains("-----BEGIN CERTIFICATE-----")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(bot_out_dir.join("tls.key"))
            .expect("tls.key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify last_renewed_at updated
    let refreshed_bots: Vec<MachineBotDto> = http
        .get(format!("{base_http}/api/v1/bots"))
        .send()
        .await
        .expect("list bots after renew")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("parse");
    let this_bot = refreshed_bots
        .iter()
        .find(|b| b.id == created_bot.bot.id)
        .expect("bot exists");
    assert!(this_bot.last_renewed_at.is_some());

    // Revoke bot and verify subsequent renewal gets 401 Unauthorized
    let del_resp = http
        .delete(format!("{base_http}/api/v1/bots/{}", created_bot.bot.id))
        .send()
        .await
        .expect("delete bot");
    assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

    let revoked_renew = anon_http
        .post(format!("{base_http}/api/v1/bots/renew"))
        .bearer_auth(&created_bot.bot_token)
        .json(&RenewBotCredentialsRequest {
            ssh_public_key: bot_priv.public_key().to_openssh().expect("pub"),
            tls_sans: vec![],
        })
        .send()
        .await
        .expect("renew after revoke");
    assert_eq!(revoked_renew.status(), reqwest::StatusCode::UNAUTHORIZED);

    // =========================================================================
    // PART B: Zero-Trust Redis RESP Proxy, Vault Autofill, Risk Guard & Audit
    // =========================================================================
    let upstream_vault_secret = format!("RedisVaultSecret#{suffix}");
    let observed_upstream = Arc::new(Mutex::new(Vec::<String>::new()));
    let (mock_redis_addr, mock_redis_task) =
        spawn_mock_redis_server(upstream_vault_secret.clone(), observed_upstream.clone()).await;

    let redis_asset_name = format!("p6-redis-{suffix}");
    let redis_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: redis_asset_name.clone(),
            protocol: AssetProtocol::Redis,
            host: "127.0.0.1".into(),
            port: mock_redis_addr.port(),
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
        .expect("create redis asset")
        .error_for_status()
        .expect("create redis asset 200")
        .json()
        .await
        .expect("parse AssetDto");

    http.post(format!(
        "{base_http}/api/v1/assets/{}/accounts",
        redis_asset.id
    ))
    .json(&CreateAssetAccountRequest {
        os_username: "default".into(),
        secret_type: SecretType::Password,
        secret_plaintext: Some(upstream_vault_secret.clone()),
    })
    .send()
    .await
    .expect("create redis account")
    .error_for_status()
    .expect("create redis account 200");

    // Create Cedar policy allowing db:connect on this Redis asset
    let policy_cedar = format!(
        "permit(\n  principal,\n  action == Picket::Action::\"db:connect\",\n  resource\n) when {{\n  resource.name == \"{redis_asset_name}\"\n}};"
    );
    http.post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-redis-{suffix}"),
            description: "Allow E2E Redis proxy connect".into(),
            cedar_text: policy_cedar,
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("create policy 200");

    // Start Redis RESP proxy listener
    let redis_proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redis proxy");
    let redis_proxy_addr = redis_proxy_listener.local_addr().expect("redis proxy addr");
    let redis_deps = state.db_gateway_deps();
    let redis_proxy_task = tokio::spawn(async move {
        let _ = serve_redis_proxy_on_listener(redis_proxy_listener, redis_deps).await;
    });

    // Connect client #1 using 2-arg Redis 6 ACL style: AUTH user+asset+default pass
    let stream = TcpStream::connect(redis_proxy_addr)
        .await
        .expect("connect to redis proxy");
    let (r_half, mut w_half) = stream.into_split();
    let mut reader = BufReader::new(r_half);

    // 1) Optional HELLO 2 pre-auth
    w_half
        .write_all(&encode_resp_array(&["HELLO", "2"]))
        .await
        .expect("send HELLO");
    let hello_reply = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read HELLO reply")
        .expect("hello bytes");
    assert!(
        String::from_utf8_lossy(&hello_reply).contains("picket-redis-proxy"),
        "unexpected HELLO reply: {}",
        String::from_utf8_lossy(&hello_reply)
    );

    // 2) Pre-auth PING must be rejected with -NOAUTH
    w_half
        .write_all(&encode_resp_array(&["PING"]))
        .await
        .expect("send pre-auth PING");
    let noauth_reply = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read NOAUTH")
        .expect("noauth bytes");
    assert!(
        String::from_utf8_lossy(&noauth_reply).starts_with("-NOAUTH"),
        "expected -NOAUTH, got: {}",
        String::from_utf8_lossy(&noauth_reply)
    );

    // 3) 2-arg AUTH with compound username -> Picket IAM + Cedar + Vault transparent upstream AUTH
    let compound = format!("{admin_user}+{redis_asset_name}+default");
    w_half
        .write_all(&encode_resp_array(&["AUTH", &compound, admin_pass]))
        .await
        .expect("send AUTH");
    let auth_reply = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read AUTH reply")
        .expect("auth bytes");
    assert_eq!(auth_reply, b"+OK\r\n");

    // 4) Allowed commands: PING & GET foo
    w_half
        .write_all(&encode_resp_array(&["PING"]))
        .await
        .expect("send PING");
    let pong = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read PONG")
        .expect("pong bytes");
    assert_eq!(pong, b"+PONG\r\n");

    w_half
        .write_all(&encode_resp_array(&["GET", "foo"]))
        .await
        .expect("send GET foo");
    let val_foo = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read GET foo")
        .expect("foo bytes");
    assert_eq!(val_foo, b"$3\r\nbar\r\n");

    // 5) Secret scrubbing in RESP bulk replies
    w_half
        .write_all(&encode_resp_array(&["GET", "secret_key"]))
        .await
        .expect("send GET secret_key");
    let scrubbed_reply = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read GET secret_key")
        .expect("secret bytes");
    let scrubbed_str = String::from_utf8_lossy(&scrubbed_reply);
    assert!(
        !scrubbed_str.contains("sk-1234567890abcdef1234567890abcdef"),
        "expected secret to be scrubbed in RESP reply: {scrubbed_str}"
    );

    // 6) Blocked commands: FLUSHALL and CONFIG SET
    w_half
        .write_all(&encode_resp_array(&["FLUSHALL"]))
        .await
        .expect("send FLUSHALL");
    let flush_reply = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read FLUSHALL block")
        .expect("flush bytes");
    assert_eq!(
        String::from_utf8_lossy(&flush_reply),
        "-ERR Picket Redis Guard: command 'FLUSHALL' is blocked by security policy\r\n"
    );

    w_half
        .write_all(&encode_resp_array(&["CONFIG", "SET", "dir", "/tmp"]))
        .await
        .expect("send CONFIG SET");
    let config_reply = read_resp_frame_raw(&mut reader, false)
        .await
        .expect("read CONFIG block")
        .expect("config bytes");
    assert_eq!(
        String::from_utf8_lossy(&config_reply),
        "-ERR Picket Redis Guard: command 'CONFIG' is blocked by security policy\r\n"
    );

    drop(w_half);
    drop(reader);

    // Also verify 1-arg AUTH `<compound>:<password>` style on a second connection
    let stream2 = TcpStream::connect(redis_proxy_addr)
        .await
        .expect("connect client 2");
    let (r2, mut w2) = stream2.into_split();
    let mut reader2 = BufReader::new(r2);
    let one_arg_auth = format!("{compound}:{admin_pass}");
    w2.write_all(&encode_resp_array(&["AUTH", &one_arg_auth]))
        .await
        .expect("send 1-arg AUTH");
    let auth2_reply = read_resp_frame_raw(&mut reader2, false)
        .await
        .expect("read 1-arg AUTH")
        .expect("auth2 bytes");
    assert_eq!(auth2_reply, b"+OK\r\n");
    w2.write_all(&encode_resp_array(&["PING"]))
        .await
        .expect("send PING 2");
    let pong2 = read_resp_frame_raw(&mut reader2, false)
        .await
        .expect("read PONG 2")
        .expect("pong2 bytes");
    assert_eq!(pong2, b"+PONG\r\n");
    drop(w2);
    drop(reader2);

    // Verify upstream mock Redis received transparent Vault AUTH + safe commands, NEVER FLUSHALL or CONFIG
    {
        let cmds = observed_upstream.lock().expect("lock observed");
        assert!(
            cmds.iter()
                .any(|c| c == &format!("AUTH {upstream_vault_secret}")),
            "upstream must receive transparent Vault AUTH: {cmds:?}"
        );
        assert!(cmds.iter().any(|c| c == "PING"));
        assert!(cmds.iter().any(|c| c == "GET foo"));
        assert!(
            !cmds.iter().any(|c| c.starts_with("FLUSHALL")),
            "FLUSHALL must never reach upstream: {cmds:?}"
        );
        assert!(
            !cmds.iter().any(|c| c.starts_with("CONFIG")),
            "CONFIG must never reach upstream: {cmds:?}"
        );
    }

    // Wait briefly for AsyncCommandWriter batch flush & session close persistence in PostgreSQL
    let mut persisted_cmds: Vec<(String, String, String)> = Vec::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let rows = sqlx::query(
            "SELECT sc.channel_type, sc.command_text, sc.risk_action \
             FROM session_commands sc \
             JOIN sessions s ON s.id = sc.session_id \
             WHERE s.asset_id = $1 AND s.protocol = 'redis' AND s.client_source = 'native_redis'",
        )
        .bind(redis_asset.id)
        .fetch_all(&state.pool)
        .await
        .expect("query session_commands");
        persisted_cmds = rows
            .into_iter()
            .map(|r| {
                (
                    r.get::<String, _>("channel_type"),
                    r.get::<String, _>("command_text"),
                    r.get::<String, _>("risk_action"),
                )
            })
            .collect();
        if persisted_cmds.len() >= 5 {
            break;
        }
    }

    let session_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions \
         WHERE asset_id = $1 AND protocol = 'redis' AND client_source = 'native_redis'",
    )
    .bind(redis_asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("count redis sessions");
    assert!(
        session_count >= 2,
        "expected >= 2 native_redis sessions persisted, got {session_count}"
    );

    assert!(
        persisted_cmds
            .iter()
            .any(|(ch, cmd, act)| ch == "sql" && cmd == "PING" && act == "allow"),
        "expected audited PING: {persisted_cmds:?}"
    );
    assert!(
        persisted_cmds
            .iter()
            .any(|(ch, cmd, act)| ch == "sql" && cmd == "GET foo" && act == "allow"),
        "expected audited GET foo: {persisted_cmds:?}"
    );
    assert!(
        persisted_cmds
            .iter()
            .any(|(ch, cmd, act)| ch == "sql" && cmd == "FLUSHALL" && act == "block"),
        "expected audited blocked FLUSHALL: {persisted_cmds:?}"
    );
    assert!(
        persisted_cmds
            .iter()
            .any(|(ch, cmd, act)| ch == "sql" && cmd == "CONFIG SET dir /tmp" && act == "block"),
        "expected audited blocked CONFIG SET: {persisted_cmds:?}"
    );

    redis_proxy_task.abort();
    mock_redis_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
    let _ = std::fs::remove_dir_all(&bot_out_dir);
}
