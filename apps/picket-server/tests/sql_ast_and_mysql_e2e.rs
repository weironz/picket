//! Phase 5 Step 32 E2E test:
//! 1. SQL AST bypass detection via `sqlparser` (piggybacked DROP, string-literal 'where' UPDATE bypass, ALTER, GRANT, comment obfuscation).
//! 2. Web SQL Workbench MySQL query execution (`POST /api/v1/db/{asset_id}/{account_id}/query`) with automatic `picket-ai` secret scrubbing & AST blocking.
//! 3. Transparent MySQL proxy `CLIENT_SSL` -> `tokio-rustls` TLS upgrade + wire-level result-row secret scrubbing!

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, LoginRequest, SecretType, UpsertPolicyRequest, WebSqlQueryRequest,
    WebSqlQueryResponse,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig};
use picket_gateway_db::mysql_proxy::{
    build_handshake_response_41, build_mysql_greeting, read_mysql_packet,
    serve_mysql_proxy_on_listener, write_mysql_packet,
};
use picket_server::{AppState, build_router};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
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
        .unwrap_or_else(|| MasterKey::from_bytes([0x52; 32]))
}

fn lenenc_str(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + s.len());
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
    out
}

fn build_col_def(name: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&lenenc_str("def"));
    p.extend_from_slice(&lenenc_str("testdb"));
    p.extend_from_slice(&lenenc_str("secrets"));
    p.extend_from_slice(&lenenc_str("secrets"));
    p.extend_from_slice(&lenenc_str(name));
    p.extend_from_slice(&lenenc_str(name));
    p.push(0x0c);
    p.extend_from_slice(&[33, 0, 255, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0]);
    p
}

/// Spawn a lightweight mock MySQL v10 server returning a 2-column result set containing a sensitive secret.
async fn spawn_mock_mysql_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mysql");
    let addr = listener.local_addr().expect("mysql addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let greeting = build_mysql_greeting("8.0.36-mock", 7);
                if write_mysql_packet(&mut sock, 0, &greeting).await.is_err() {
                    return;
                }
                let Ok((seq, _resp)) = read_mysql_packet(&mut sock).await else {
                    return;
                };
                // Auth OK
                let _ = write_mysql_packet(&mut sock, seq + 1, &[0, 0, 0, 2, 0, 0, 0]).await;

                while let Ok((q_seq, pkt)) = read_mysql_packet(&mut sock).await {
                    if pkt.first() == Some(&0x01) {
                        break;
                    }
                    if pkt.first() == Some(&0x03) {
                        // Return 2 columns: user_name, leaked_secret
                        let _ = write_mysql_packet(&mut sock, q_seq + 1, &[2]).await;
                        let _ =
                            write_mysql_packet(&mut sock, q_seq + 2, &build_col_def("user_name"))
                                .await;
                        let _ = write_mysql_packet(
                            &mut sock,
                            q_seq + 3,
                            &build_col_def("leaked_secret"),
                        )
                        .await;
                        let _ = write_mysql_packet(&mut sock, q_seq + 4, &[0xfe, 0, 0, 2, 0]).await;
                        let mut row = Vec::new();
                        row.extend_from_slice(&lenenc_str("alice"));
                        row.extend_from_slice(&lenenc_str("PGPASSWORD=MysqlLeak999"));
                        let _ = write_mysql_packet(&mut sock, q_seq + 5, &row).await;
                        let _ = write_mysql_packet(&mut sock, q_seq + 6, &[0xfe, 0, 0, 2, 0]).await;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn sql_ast_guard_mysql_websql_and_mysql_tls_scrubbing_e2e() {
    let suffix = &Uuid::now_v7().to_string()[..8];
    let rec_dir = std::env::temp_dir().join(format!("picket-s32-{suffix}"));
    let _ = std::fs::create_dir_all(&rec_dir);

    let (mock_mysql_addr, mock_mysql_task) = spawn_mock_mysql_server().await;

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://{http_addr}");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: format!("picket-s32-{suffix}"),
        public_url: base_http.clone(),
        http_bind: http_addr,
        ssh_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        database_url: Some(test_database_url()),
        master_key: Some(test_master_key()),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: format!("s32admin_{suffix}"),
        init_admin_password: Some("Step32#Pass!".into()),
        session_idle_timeout_secs: 3600,
    };

    let state = AppState::init(&cfg).await.expect("init AppState");
    let admin_user = format!("s32admin_{suffix}");
    let admin_pass = "Step32#Pass!";
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash");
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, status, role) \
         VALUES ($1, $2, $3, $4, 'active', 'admin') ON CONFLICT (username) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(&admin_user)
    .bind(format!("{admin_user}@example.com"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("seed admin");

    // Issue self-signed server TLS config for MySQL CLIENT_SSL test
    let issued_tls = state
        .x509_ca
        .issue_server_cert(&["127.0.0.1".into(), "localhost".into()], 7)
        .await
        .expect("issue server cert");
    let tls_cfg = picket_server::tls::build_tls_config_from_pem(
        &issued_tls.cert_chain_pem,
        &issued_tls.key_pem,
        &[],
    )
    .expect("build rustls config");

    let mysql_proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mysql proxy");
    let mysql_proxy_addr = mysql_proxy_listener.local_addr().expect("mysql proxy addr");
    let mysql_deps = state.db_gateway_deps_with_tls(Some(tls_cfg));
    let mysql_proxy_task = tokio::spawn(async move {
        let _ = serve_mysql_proxy_on_listener(mysql_proxy_listener, mysql_deps).await;
    });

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
        .expect("login 200");

    // Create MySQL asset + account + Cedar policies (db:query + db:connect)
    let mysql_name = format!("s32-mysql-{suffix}");
    let mysql_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: mysql_name.clone(),
            protocol: AssetProtocol::Mysql,
            host: "127.0.0.1".into(),
            port: mock_mysql_addr.port(),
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
        .expect("create mysql asset")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("asset json");

    let mysql_acc: picket_api_types::AssetAccountDto = http
        .post(format!(
            "{base_http}/api/v1/assets/{}/accounts",
            mysql_asset.id
        ))
        .json(&CreateAssetAccountRequest {
            os_username: "root".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("mock_mysql_pw".into()),
        })
        .send()
        .await
        .expect("create mysql acc")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("acc json");

    let _ = http
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("s32-db-all-{suffix}"),
            description: "allow mysql websql & proxy".into(),
            cedar_text: format!(
                r#"permit(principal == Picket::User::"{admin_user}", action in [Picket::Action::"db:query", Picket::Action::"db:connect"], resource) when {{ resource.env == "dev" }};"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("policy");

    // === 1. Web SQL MySQL execution + secret scrubbing ===
    let q_res: WebSqlQueryResponse = http
        .post(format!(
            "{base_http}/api/v1/db/{}/{}/query",
            mysql_asset.id, mysql_acc.id
        ))
        .json(&WebSqlQueryRequest {
            sql: "SELECT user_name, leaked_secret FROM secrets WHERE id = 1".into(),
            database: Some("testdb".into()),
            max_rows: Some(10),
        })
        .send()
        .await
        .expect("mysql websql")
        .error_for_status()
        .expect("mysql websql 200")
        .json()
        .await
        .expect("websql json");

    assert_eq!(q_res.columns, vec!["user_name", "leaked_secret"]);
    assert_eq!(q_res.rows.len(), 1);
    assert_eq!(q_res.rows[0][0], "alice");
    assert!(q_res.rows[0][1].contains("[REDACTED]"));
    assert!(!q_res.rows[0][1].contains("MysqlLeak999"));

    // === 2. SQL AST Guard blocks piggybacked DDL & string-literal 'where' UPDATE bypass ===
    for bad_sql in [
        "SELECT 1; DROP TABLE users;",
        "UPDATE users SET bio = 'where id=1'",
        "ALTER TABLE users ADD COLUMN backdoor TEXT",
        "DR/**/OP TABLE users",
    ] {
        let resp = http
            .post(format!(
                "{base_http}/api/v1/db/{}/{}/query",
                mysql_asset.id, mysql_acc.id
            ))
            .json(&WebSqlQueryRequest {
                sql: bad_sql.into(),
                database: Some("testdb".into()),
                max_rows: Some(10),
            })
            .send()
            .await
            .expect("bad sql req");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::FORBIDDEN,
            "SQL AST guard must block '{bad_sql}'"
        );
    }

    // === 3. MySQL transparent proxy CLIENT_SSL -> rustls TLS upgrade + wire-level row scrubbing ===
    let ca_pem = state.x509_ca.root_ca_cert_pem().await;
    let mut root_store = rustls::RootCertStore::empty();
    let ca_cert = <CertificateDer<'static> as rustls::pki_types::pem::PemObject>::from_pem_slice(
        ca_pem.as_bytes(),
    )
    .expect("parse ca pem");
    root_store.add(ca_cert).expect("add ca");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_cfg));

    let mut tcp = TcpStream::connect(mysql_proxy_addr)
        .await
        .expect("connect mysql proxy");
    let (_seq, greeting) = read_mysql_packet(&mut tcp).await.expect("greeting");
    assert_eq!(greeting[0], 10);

    // Send 32-byte MySQL SSLRequest (CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION)
    let mut ssl_req = vec![0u8; 32];
    let ssl_caps: u32 = 0x0000_0200 | 0x0000_0800 | 0x0000_8000;
    ssl_req[0..4].copy_from_slice(&ssl_caps.to_le_bytes());
    ssl_req[4..8].copy_from_slice(&(16_777_216u32).to_le_bytes());
    ssl_req[8] = 45;
    write_mysql_packet(&mut tcp, 1, &ssl_req)
        .await
        .expect("write ssl req");

    let mut tls_stream = connector
        .connect(ServerName::try_from("localhost").expect("sni"), tcp)
        .await
        .expect("mysql client rustls handshake");

    // Send HandshakeResponse41 over TLS with compound '+' user
    let hs = build_handshake_response_41(
        &format!("{admin_user}+{mysql_name}+root"),
        admin_pass.as_bytes(),
        Some("testdb"),
    );
    write_mysql_packet(&mut tls_stream, 2, &hs)
        .await
        .expect("write handshake over tls");
    let (_ok_seq, ok_pkt) = read_mysql_packet(&mut tls_stream).await.expect("auth ok");
    assert_eq!(ok_pkt.first(), Some(&0x00), "MySQL TLS auth must succeed");

    // Run COM_QUERY over TLS and verify wire-level DataRow scrubbing redacted MysqlLeak999!
    let mut q = vec![0x03];
    q.extend_from_slice(b"SELECT user_name, leaked_secret FROM secrets");
    write_mysql_packet(&mut tls_stream, 0, &q)
        .await
        .expect("write query");
    let _ = read_mysql_packet(&mut tls_stream).await.expect("col count");
    let _ = read_mysql_packet(&mut tls_stream).await.expect("col 1");
    let _ = read_mysql_packet(&mut tls_stream).await.expect("col 2");
    let _ = read_mysql_packet(&mut tls_stream).await.expect("eof 1");
    let (_r_seq, row_pkt) = read_mysql_packet(&mut tls_stream).await.expect("row pkt");
    let row_text = String::from_utf8_lossy(&row_pkt);
    assert!(
        row_text.contains("[REDACTED]") && !row_text.contains("MysqlLeak999"),
        "transparent MySQL TLS proxy must scrub sensitive token in transit, got: {row_text}"
    );

    mysql_proxy_task.abort();
    mock_mysql_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
