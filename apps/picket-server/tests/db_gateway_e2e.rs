use std::path::PathBuf;
use std::time::Duration;

use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, LoginRequest, SecretType, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_gateway_db::mysql_proxy::serve_mysql_proxy_on_listener;
use picket_gateway_db::pg_proxy::serve_postgres_proxy_on_listener;
use picket_server::{AppState, build_router};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Connection, PgConnection, Row};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
async fn postgres_proxy_scram_auth_sql_guard_and_audit() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live PG proxy E2E test: .env not present");
        return;
    };
    let (pg_user, pg_pass, pg_host, pg_port, pg_db) =
        parse_pg_url(&db_url).expect("parse DATABASE_URL");

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://127.0.0.1:{}", http_addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-pg-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "pg-e2e-node".into(),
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

    // Start PostgreSQL transparent proxy on an ephemeral port
    let pg_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind pg proxy");
    let pg_proxy_addr = pg_listener.local_addr().expect("pg proxy addr");
    let pg_deps = state.db_gateway_deps();
    let pg_proxy_task = tokio::spawn(async move {
        let _ = serve_postgres_proxy_on_listener(pg_listener, pg_deps).await;
    });

    // Start HTTP Control Plane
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
    let admin_user = format!("pg_admin_{suffix}");
    let admin_pass = "PgAdmin#2026";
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

    // Create a PostgreSQL asset pointing to our live dev PostgreSQL 16
    let asset_name = format!("dev-pg-{suffix}");
    let asset: AssetDto = client
        .post(format!("{base_http}/api/v1/assets"))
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
        .expect("create pg asset 200")
        .json()
        .await
        .expect("parse asset");

    client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: pg_user.clone(),
            secret_type: SecretType::Password,
            secret_plaintext: Some(pg_pass),
        })
        .send()
        .await
        .expect("create db account")
        .error_for_status()
        .expect("create db account 200");

    // Add Cedar policy permitting `db:connect` on this PostgreSQL asset
    client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-pg-connect-{suffix}"),
            description: "Allow DB connect for PG proxy E2E".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action == Picket::Action::\"db:connect\",\n  resource\n) when {{\n  resource.name == \"{asset_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("create policy 200");

    // Connect a REAL sqlx::PgConnection through Picket's transparent PG proxy!
    let compound_user = format!("{admin_user}#{asset_name}#{pg_user}");
    let opts = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(pg_proxy_addr.port())
        .username(&compound_user)
        .password(admin_pass)
        .database(&pg_db)
        .ssl_mode(PgSslMode::Disable);

    let mut conn = PgConnection::connect_with(&opts)
        .await
        .expect("sqlx should authenticate through Picket PG proxy to upstream PG16 SCRAM");

    // 1. Safe query succeeds
    let row = sqlx::query("SELECT 42 AS answer")
        .fetch_one(&mut conn)
        .await
        .expect("SELECT 42 should succeed");
    let answer: i32 = row.get("answer");
    assert_eq!(answer, 42);

    // 2. High-risk DDL (`DROP TABLE`) is intercepted and blocked with SQLSTATE 42501
    let drop_err = sqlx::query("DROP TABLE IF EXISTS definitely_not_allowed")
        .execute(&mut conn)
        .await
        .expect_err("DROP TABLE must be blocked by Picket SQL Guard");
    let drop_msg = drop_err.to_string();
    assert!(
        drop_msg.contains("42501")
            || drop_msg.contains("Picket SQL AST Guard")
            || drop_msg.contains("Picket SQL Guard"),
        "expected SQL Guard 42501 block, got: {drop_msg}"
    );

    // 3. Unqualified DELETE (missing WHERE) is blocked with 42501
    let del_err = sqlx::query("DELETE FROM assets")
        .execute(&mut conn)
        .await
        .expect_err("DELETE without WHERE must be blocked");
    let del_msg = del_err.to_string();
    assert!(
        del_msg.contains("42501")
            || del_msg.contains("Picket SQL AST Guard")
            || del_msg.contains("Picket SQL Guard"),
        "expected SQL Guard block for unqualified DELETE, got: {del_msg}"
    );

    // 4. Connection remains healthy after blocked statements
    let row2 = sqlx::query("SELECT 7 AS still_alive")
        .fetch_one(&mut conn)
        .await
        .expect("connection should stay alive after blocked SQL");
    let still_alive: i32 = row2.get("still_alive");
    assert_eq!(still_alive, 7);

    conn.close().await.expect("close pg conn");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 5. Verify PostgreSQL audit tables captured session + allowed & blocked SQL commands
    let session_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions \
         WHERE asset_id = $1 AND protocol = 'postgres' AND client_source = 'native_pg'",
    )
    .bind(asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("query sessions");
    assert!(session_count >= 1, "expected audited postgres session");

    let blocked_sql_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM session_commands sc \
         JOIN sessions s ON s.id = sc.session_id \
         WHERE s.asset_id = $1 AND sc.channel_type = 'sql' AND sc.risk_action = 'block'",
    )
    .bind(asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("query blocked sql");
    assert!(
        blocked_sql_count >= 2,
        "expected at least 2 blocked SQL audit rows, got {blocked_sql_count}"
    );

    let allowed_sql_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM session_commands sc \
         JOIN sessions s ON s.id = sc.session_id \
         WHERE s.asset_id = $1 AND sc.channel_type = 'sql' AND sc.risk_action = 'allow'",
    )
    .bind(asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("query allowed sql");
    assert!(
        allowed_sql_count >= 2,
        "expected at least 2 allowed SQL audit rows, got {allowed_sql_count}"
    );

    pg_proxy_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}

#[tokio::test]
async fn mysql_proxy_handshake_sql_guard_and_audit() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live MySQL proxy E2E test: .env not present");
        return;
    };

    // Start in-process mock MySQL v10 upstream server
    let mock_mysql_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock mysql");
    let mock_mysql_port = mock_mysql_listener.local_addr().expect("mock addr").port();
    let mock_mysql_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = mock_mysql_listener.accept().await {
            // Send Initial Handshake v10 packet
            let mut hs = Vec::new();
            hs.push(10); // protocol v10
            hs.extend_from_slice(b"8.0.36-mock\0");
            hs.extend_from_slice(&1u32.to_le_bytes()); // conn_id
            hs.extend_from_slice(b"12345678"); // auth-plugin-data-part-1
            hs.push(0); // filler
            let caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0008_0000 | 0x0020_0000;
            hs.extend_from_slice(&(caps as u16).to_le_bytes());
            hs.push(0x21); // utf8
            hs.extend_from_slice(&2u16.to_le_bytes());
            hs.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
            hs.push(21);
            hs.extend_from_slice(&[0u8; 10]);
            hs.extend_from_slice(b"abcdefghijkl\0"); // auth-plugin-data-part-2
            hs.extend_from_slice(b"mysql_native_password\0");
            write_mysql_pkt(&mut sock, 0, &hs).await;

            // Read client handshake response
            let (_seq, _resp) = read_mysql_pkt(&mut sock).await;
            // Reply OK packet
            write_mysql_pkt(&mut sock, 2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).await;

            // Command loop
            loop {
                let Some((seq, payload)) = try_read_mysql_pkt(&mut sock).await else {
                    break;
                };
                if payload.first() == Some(&0x01) {
                    break; // COM_QUIT
                }
                // Reply OK to allowed COM_QUERY
                write_mysql_pkt(
                    &mut sock,
                    seq.wrapping_add(1),
                    &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00],
                )
                .await;
            }
        }
    });

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://127.0.0.1:{}", http_addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-mysql-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "mysql-e2e-node".into(),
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

    let mysql_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mysql proxy");
    let mysql_proxy_addr = mysql_listener.local_addr().expect("mysql proxy addr");
    let mysql_deps = state.db_gateway_deps();
    let mysql_proxy_task = tokio::spawn(async move {
        let _ = serve_mysql_proxy_on_listener(mysql_listener, mysql_deps).await;
    });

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
    let admin_user = format!("my_admin_{suffix}");
    let admin_pass = "MyAdmin#2026";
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

    let asset_name = format!("dev-mysql-{suffix}");
    let asset: AssetDto = client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
            protocol: AssetProtocol::Mysql,
            host: "127.0.0.1".into(),
            port: mock_mysql_port,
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
        .expect("create mysql asset")
        .error_for_status()
        .expect("create mysql asset 200")
        .json()
        .await
        .expect("parse asset");

    client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "appuser".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("UpstreamMySql#2026".into()),
        })
        .send()
        .await
        .expect("create mysql account")
        .error_for_status()
        .expect("create mysql account 200");

    client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-mysql-connect-{suffix}"),
            description: "Allow DB connect for MySQL proxy E2E".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action == Picket::Action::\"db:connect\",\n  resource\n) when {{\n  resource.name == \"{asset_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("create policy 200");

    // Connect lightweight MySQL v10 client to Picket MySQL proxy
    let mut sock = TcpStream::connect(mysql_proxy_addr)
        .await
        .expect("connect mysql proxy");
    let (_seq, greeting) = read_mysql_pkt(&mut sock).await;
    assert_eq!(greeting[0], 10, "expected MySQL v10 greeting");

    // Build HandshakeResponse41 with compound username and cleartext Picket password
    let compound_user = format!("{admin_user}#{asset_name}#appuser");
    let mut resp = Vec::new();
    let caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    resp.extend_from_slice(&caps.to_le_bytes());
    resp.extend_from_slice(&0x0100_0000u32.to_le_bytes());
    resp.push(0x21);
    resp.extend_from_slice(&[0u8; 23]);
    resp.extend_from_slice(compound_user.as_bytes());
    resp.push(0);
    resp.push(u8::try_from(admin_pass.len()).expect("len"));
    resp.extend_from_slice(admin_pass.as_bytes());
    resp.extend_from_slice(b"mysql_clear_password\0");
    write_mysql_pkt(&mut sock, 1, &resp).await;

    let (_seq, auth_ok) = read_mysql_pkt(&mut sock).await;
    assert_eq!(
        auth_ok[0], 0x00,
        "expected MySQL OK packet after proxy auth"
    );

    // 1. Safe query succeeds -> OK packet (0x00)
    let mut q1 = vec![0x03];
    q1.extend_from_slice(b"SELECT 1");
    write_mysql_pkt(&mut sock, 0, &q1).await;
    let (_seq, q1_resp) = read_mysql_pkt(&mut sock).await;
    assert_eq!(q1_resp[0], 0x00, "SELECT 1 should succeed");

    // 2. High-risk SQL (`DROP DATABASE prod`) -> blocked with MySQL ERR_Packet (0xFF, code 1142)
    let mut q2 = vec![0x03];
    q2.extend_from_slice(b"DROP DATABASE prod");
    write_mysql_pkt(&mut sock, 0, &q2).await;
    let (_seq, q2_resp) = read_mysql_pkt(&mut sock).await;
    assert_eq!(q2_resp[0], 0xFF, "DROP DATABASE must return ERR_Packet");
    let err_code = u16::from_le_bytes([q2_resp[1], q2_resp[2]]);
    assert_eq!(err_code, 1142, "expected MySQL error code 1142");

    // Send COM_QUIT
    write_mysql_pkt(&mut sock, 0, &[0x01]).await;
    drop(sock);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let blocked_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM session_commands sc \
         JOIN sessions s ON s.id = sc.session_id \
         WHERE s.asset_id = $1 AND sc.channel_type = 'sql' AND sc.risk_action = 'block'",
    )
    .bind(asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("query blocked mysql sql");
    assert_eq!(blocked_count, 1);

    mock_mysql_task.abort();
    mysql_proxy_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}

async fn write_mysql_pkt(sock: &mut TcpStream, seq: u8, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ];
    sock.write_all(&hdr).await.expect("write hdr");
    sock.write_all(payload).await.expect("write payload");
    sock.flush().await.expect("flush");
}

async fn read_mysql_pkt(sock: &mut TcpStream) -> (u8, Vec<u8>) {
    try_read_mysql_pkt(sock).await.expect("read mysql pkt")
}

async fn try_read_mysql_pkt(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await.ok()?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut buf = vec![0u8; len];
    sock.read_exact(&mut buf).await.ok()?;
    Some((hdr[3], buf))
}
