//! End-to-end verification of `picket-cli` Teleport `tsh` parity:
//! - `picket kube ls` & `picket kube login <cluster> --kubeconfig <tmp>` (short-lived X.509 cert + CA)
//! - `picket db ls` & `picket db connect <asset> --print-only` for PostgreSQL, MySQL, and Redis
//! - `picket apps` & `picket_cli::proxy::start_app_proxy_listener` live local HTTP proxy with automatic
//!   `picket_session` cookie injection and Cedar `app:access` enforcement
//! - `picket_cli::proxy::start_tcp_proxy_listener` local TCP port forwarding

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use axum::extract::Query;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, CreateWebAppRequest, LoginRequest, SecretType, UpsertPolicyRequest,
    WebAppDto,
};
use picket_cli::config::CliSessionConfig;
use picket_cli::proxy::{start_app_proxy_listener, start_tcp_proxy_listener};
use picket_cli::{DbCommand, KubeCommand, PicketCli, PicketCommand, execute};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_server::{AppState, build_router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn load_env_var(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key)
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    let env_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    let content = std::fs::read_to_string(env_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.trim().strip_prefix(&format!("{key}=")) {
            let trimmed = rest.trim().trim_matches('"');
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[tokio::test]
async fn picket_cli_tsh_parity_kube_db_apps_and_proxy_e2e() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live CLI tsh parity E2E test: .env not present");
        return;
    };

    // Verify CLI argument parsing for all new `tsh` parity commands
    assert!(PicketCli::try_parse_from(["picket", "kube", "ls"]).is_ok());
    assert!(
        PicketCli::try_parse_from([
            "picket",
            "kube",
            "login",
            "prod-eks",
            "--kubeconfig",
            "/tmp/kc.yaml",
            "--ttl-secs",
            "3600",
        ])
        .is_ok()
    );
    assert!(PicketCli::try_parse_from(["picket", "db", "ls"]).is_ok());
    assert!(
        PicketCli::try_parse_from([
            "picket",
            "db",
            "connect",
            "prod-redis",
            "--redis-port",
            "6380",
            "--print-only",
        ])
        .is_ok()
    );
    assert!(PicketCli::try_parse_from(["picket", "apps"]).is_ok());
    assert!(
        PicketCli::try_parse_from([
            "picket",
            "proxy",
            "app",
            "grafana",
            "--listen",
            "127.0.0.1:0"
        ])
        .is_ok()
    );
    assert!(
        PicketCli::try_parse_from([
            "picket",
            "proxy",
            "tcp",
            "127.0.0.1:5432",
            "--listen",
            "127.0.0.1:0",
        ])
        .is_ok()
    );

    // 1. Mock internal Web App upstream (verifies X-Picket-User, Vault header injection, query, and POST body)
    let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let app_addr = app_listener.local_addr().expect("app addr");
    let mock_app_router = Router::new()
        .route(
            "/api/whoami",
            get(
                |headers: HeaderMap, Query(q): Query<BTreeMap<String, String>>| async move {
                    let user = headers
                        .get("x-picket-user")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let secret = headers
                        .get("x-internal-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let client_hdr = headers
                        .get("x-cli-trace")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    Json(serde_json::json!({
                        "service": "internal-portal",
                        "picket_user": user,
                        "injected_token": secret,
                        "cli_trace": client_hdr,
                        "env_query": q.get("env").cloned().unwrap_or_default(),
                    }))
                },
            ),
        )
        .route(
            "/api/echo",
            post(
                |headers: HeaderMap, Json(payload): Json<serde_json::Value>| async move {
                    let user = headers
                        .get("x-picket-user")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    Json(serde_json::json!({
                        "echoed": payload,
                        "picket_user": user,
                    }))
                },
            ),
        );
    let mock_app_task = tokio::spawn(async move {
        let _ = axum::serve(app_listener, mock_app_router).await;
    });

    // 2. Boot Picket Control Plane
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-tsh-parity-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");
    let cli_cfg_path = rec_dir.join("session.json");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "cli-tsh-parity-node".into(),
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
    let username = format!("tsh_ops_{suffix}");
    let pass = "TshOps#2026";
    let pw_hash = picket_iam::hash_password(pass).expect("hash");

    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(new_id_v7())
    .bind(&username)
    .bind(format!("{username}@picket.test"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("insert user");

    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Seed assets + web app via REST API
    let http = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("http");
    http.post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: username.clone(),
            password: pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("seed login")
        .error_for_status()
        .expect("seed login 200");

    // Seed K8s cluster asset
    let k8s_name = format!("tsh-k8s-{suffix}");
    let k8s_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: k8s_name.clone(),
            protocol: AssetProtocol::K8s,
            host: "https://10.1.40.10:6443".into(),
            port: 6443,
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Prod,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        })
        .send()
        .await
        .expect("create k8s")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("k8s dto");

    http.post(format!(
        "{base_http}/api/v1/assets/{}/accounts",
        k8s_asset.id
    ))
    .json(&CreateAssetAccountRequest {
        os_username: "picket-sa".into(),
        secret_type: SecretType::BearerToken,
        secret_plaintext: Some("mock-k8s-sa-token".into()),
    })
    .send()
    .await
    .expect("create k8s account")
    .error_for_status()
    .expect("200");

    // Seed PostgreSQL, MySQL, and Redis database assets
    let pg_name = format!("tsh-pg-{suffix}");
    let pg_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: pg_name.clone(),
            protocol: AssetProtocol::Postgres,
            host: "10.1.50.11".into(),
            port: 5432,
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Prod,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        })
        .send()
        .await
        .expect("create pg")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("pg dto");
    http.post(format!(
        "{base_http}/api/v1/assets/{}/accounts",
        pg_asset.id
    ))
    .json(&CreateAssetAccountRequest {
        os_username: "pgops".into(),
        secret_type: SecretType::Password,
        secret_plaintext: Some("pg-secret".into()),
    })
    .send()
    .await
    .expect("pg acc")
    .error_for_status()
    .expect("200");

    let mysql_name = format!("tsh-mysql-{suffix}");
    let mysql_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: mysql_name.clone(),
            protocol: AssetProtocol::Mysql,
            host: "10.1.50.12".into(),
            port: 3306,
            auth_mode: AssetAuthMode::Vault,
            agent_id: None,
            env: AssetEnv::Staging,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        })
        .send()
        .await
        .expect("create mysql")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("mysql dto");
    http.post(format!(
        "{base_http}/api/v1/assets/{}/accounts",
        mysql_asset.id
    ))
    .json(&CreateAssetAccountRequest {
        os_username: "myops".into(),
        secret_type: SecretType::Password,
        secret_plaintext: Some("mysql-secret".into()),
    })
    .send()
    .await
    .expect("mysql acc")
    .error_for_status()
    .expect("200");

    let redis_name = format!("tsh-redis-{suffix}");
    let redis_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: redis_name.clone(),
            protocol: AssetProtocol::Redis,
            host: "10.1.50.13".into(),
            port: 6379,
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
        .expect("create redis")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("redis dto");
    http.post(format!(
        "{base_http}/api/v1/assets/{}/accounts",
        redis_asset.id
    ))
    .json(&CreateAssetAccountRequest {
        os_username: "cacheops".into(),
        secret_type: SecretType::Password,
        secret_plaintext: Some("redis-secret".into()),
    })
    .send()
    .await
    .expect("redis acc")
    .error_for_status()
    .expect("200");

    // Seed Zero-Trust Web App
    let app_slug = format!("portal-{suffix}");
    let mut inject = BTreeMap::new();
    inject.insert("X-Internal-Token".into(), "tsh-vault-token-99".into());
    let web_app: WebAppDto = http
        .post(format!("{base_http}/api/v1/web-apps"))
        .json(&CreateWebAppRequest {
            name: format!("Portal-{suffix}"),
            slug: app_slug.clone(),
            upstream_url: format!("http://{app_addr}"),
            agent_id: None,
            env: "staging".into(),
            description: "Internal Ops Portal".into(),
            inject_headers: inject,
        })
        .send()
        .await
        .expect("create web app")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("web app dto");
    assert_eq!(web_app.slug, app_slug);

    // 3. Log in via `picket login`
    execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Login {
            server: base_http.clone(),
            user: username.clone(),
            password: Some(pass.into()),
            totp: None,
        },
    })
    .await
    .expect("picket login");

    // === (a) `picket kube ls` & `picket kube login` ===
    let kube_ls = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Kube {
            command: KubeCommand::Ls,
        },
    })
    .await
    .expect("picket kube ls");
    assert!(kube_ls.contains(&k8s_name), "kube ls output: {kube_ls}");
    assert!(
        !kube_ls.contains(&pg_name),
        "kube ls must only list K8s clusters"
    );

    // Grant Cedar `k8s:read` so `POST /api/v1/k8s/{id}/client-cert` succeeds
    http.post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("tsh-k8s-policy-{suffix}"),
            description: "allow k8s:read for tsh parity test".into(),
            cedar_text: format!(
                r#"permit(principal == Picket::User::"{username}", action == Picket::Action::"k8s:read", resource);"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create k8s policy")
        .error_for_status()
        .expect("200");

    let kubeconfig_out = rec_dir.join("kube").join("tsh-config.yaml");
    let kube_login_summary = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Kube {
            command: KubeCommand::Login {
                cluster: k8s_name.clone(),
                kubeconfig: Some(kubeconfig_out.clone()),
                ttl_secs: Some(3600),
            },
        },
    })
    .await
    .expect("picket kube login");
    assert!(
        kube_login_summary.contains(&k8s_name),
        "summary missing cluster: {kube_login_summary}"
    );
    assert!(
        kube_login_summary.contains(&kubeconfig_out.display().to_string()),
        "summary missing path: {kube_login_summary}"
    );
    assert!(
        kube_login_summary.contains("Expires at:") && kube_login_summary.contains("UTC"),
        "summary missing expiry: {kube_login_summary}"
    );

    let kc_yaml = std::fs::read_to_string(&kubeconfig_out).expect("read written kubeconfig");
    assert!(kc_yaml.contains("apiVersion: v1"));
    assert!(kc_yaml.contains("kind: Config"));
    assert!(kc_yaml.contains("certificate-authority-data:"));
    assert!(kc_yaml.contains("client-certificate-data:"));
    assert!(kc_yaml.contains("client-key-data:"));
    assert!(kc_yaml.contains(&format!("current-context: {k8s_name}")));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&kubeconfig_out)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "kubeconfig must be chmod 0600");
    }

    // === (b) `picket db ls` & `picket db connect --print-only` (PG / MySQL / Redis) ===
    let db_ls = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Db {
            command: DbCommand::Ls,
        },
    })
    .await
    .expect("picket db ls");
    assert!(db_ls.contains(&pg_name), "db ls missing pg: {db_ls}");
    assert!(db_ls.contains(&mysql_name), "db ls missing mysql: {db_ls}");
    assert!(db_ls.contains(&redis_name), "db ls missing redis: {db_ls}");
    assert!(
        !db_ls.contains(&k8s_name),
        "db ls must exclude non-DB assets"
    );

    let pg_cmd = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Db {
            command: DbCommand::Connect {
                asset: pg_name.clone(),
                account: None,
                database: Some("appdb".into()),
                pg_port: 5433,
                mysql_port: 3307,
                redis_port: 6380,
                print_only: true,
            },
        },
    })
    .await
    .expect("db connect pg");
    assert_eq!(
        pg_cmd,
        format!(
            "psql \"host=127.0.0.1 port=5433 user={username}+{pg_name}+pgops dbname=appdb sslmode=require\""
        )
    );

    let mysql_cmd = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Db {
            command: DbCommand::Connect {
                asset: mysql_name.clone(),
                account: None,
                database: Some("billing".into()),
                pg_port: 5433,
                mysql_port: 3307,
                redis_port: 6380,
                print_only: true,
            },
        },
    })
    .await
    .expect("db connect mysql");
    assert_eq!(
        mysql_cmd,
        format!("mysql -h 127.0.0.1 -P 3307 -u {username}+{mysql_name}+myops -p billing")
    );

    let redis_cmd = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Db {
            command: DbCommand::Connect {
                asset: redis_name.clone(),
                account: None,
                database: None,
                pg_port: 5433,
                mysql_port: 3307,
                redis_port: 6380,
                print_only: true,
            },
        },
    })
    .await
    .expect("db connect redis");
    assert_eq!(
        redis_cmd,
        format!("redis-cli -h 127.0.0.1 -p 6380 --user {username}+{redis_name}+cacheops --askpass")
    );

    // === (c) `picket apps` & live `start_app_proxy_listener` ===
    let apps_out = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Apps,
    })
    .await
    .expect("picket apps");
    assert!(apps_out.contains(&app_slug), "apps output: {apps_out}");
    assert!(
        apps_out.contains(&format!("/app/{app_slug}")),
        "apps proxy path missing: {apps_out}"
    );
    assert!(apps_out.contains("staging"), "apps env missing: {apps_out}");

    // Start local HTTP app proxy using the saved CLI session cookie
    let saved_cfg = CliSessionConfig::load(&cli_cfg_path).expect("load cli session");
    let (proxy_addr, proxy_handle) = start_app_proxy_listener(
        saved_cfg.server_url.clone(),
        saved_cfg.session_cookie.clone(),
        app_slug.clone(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .await
    .expect("start app proxy");

    // Plain local HTTP client with NO cookies at all
    let local_client = reqwest::Client::new();

    // Before Cedar `app:access` policy -> 403 Forbidden relayed cleanly
    let denied_resp = local_client
        .get(format!("http://{proxy_addr}/api/whoami?env=staging"))
        .send()
        .await
        .expect("proxy request before policy");
    assert_eq!(denied_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // Add Cedar policy granting `app:access`
    http.post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("tsh-app-policy-{suffix}"),
            description: "allow app:access for tsh parity test".into(),
            cedar_text: format!(
                r#"permit(principal == Picket::User::"{username}", action == Picket::Action::"app:access", resource);"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create app policy")
        .error_for_status()
        .expect("200");

    // After Cedar policy -> 200 OK with cookie auto-injected, custom header, query params & Vault header!
    let ok_resp = local_client
        .get(format!("http://{proxy_addr}/api/whoami?env=staging"))
        .header("X-Cli-Trace", "trace-42")
        .send()
        .await
        .expect("proxy request after policy");
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    let body_json: serde_json::Value = ok_resp.json().await.expect("parse proxied json");
    assert_eq!(body_json["service"], "internal-portal");
    assert_eq!(body_json["picket_user"], username);
    assert_eq!(body_json["injected_token"], "tsh-vault-token-99");
    assert_eq!(body_json["cli_trace"], "trace-42");
    assert_eq!(body_json["env_query"], "staging");

    // Also verify POST with JSON body through the local app proxy
    let post_resp = local_client
        .post(format!("http://{proxy_addr}/api/echo"))
        .json(&serde_json::json!({ "action": "deploy", "replicas": 3 }))
        .send()
        .await
        .expect("proxy post");
    assert_eq!(post_resp.status(), reqwest::StatusCode::OK);
    let post_json: serde_json::Value = post_resp.json().await.expect("parse post json");
    assert_eq!(post_json["picket_user"], username);
    assert_eq!(post_json["echoed"]["action"], "deploy");
    assert_eq!(post_json["echoed"]["replicas"], 3);

    proxy_handle.abort();

    // === (d) `start_tcp_proxy_listener` local TCP port forwarding ===
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo_listener.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let (tcp_proxy_addr, tcp_proxy_handle) =
        start_tcp_proxy_listener(echo_addr.to_string(), SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("start tcp proxy");
    let mut tcp_client = TcpStream::connect(tcp_proxy_addr)
        .await
        .expect("connect tcp proxy");
    tcp_client
        .write_all(b"ping-picket-tcp")
        .await
        .expect("write");
    let mut reply = [0u8; 15];
    tcp_client.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"ping-picket-tcp");

    tcp_proxy_handle.abort();
    echo_task.abort();
    mock_app_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
