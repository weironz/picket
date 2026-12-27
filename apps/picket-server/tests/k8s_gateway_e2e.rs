use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get};
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, LoginRequest, SecretType, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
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
async fn k8s_proxy_kubeconfig_bearer_injection_cedar_and_audit() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live K8s proxy E2E test: .env not present");
        return;
    };

    const EXPECTED_SA_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InBpY2tldC1tb2NrLXNhIn0.mock";

    // Start in-process mock Kubernetes API server verifying Vault Bearer token injection
    let mock_k8s_app = Router::new()
        .route(
            "/api/v1/namespaces/default/pods",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth != format!("Bearer {EXPECTED_SA_TOKEN}") {
                    return (
                        StatusCode::UNAUTHORIZED,
                        r#"{"kind":"Status","status":"Failure","reason":"Unauthorized"}"#,
                    );
                }
                (
                    StatusCode::OK,
                    r#"{"kind":"PodList","items":[{"metadata":{"name":"gpu-worker-1"}}]}"#,
                )
            }),
        )
        .route(
            "/api/v1/namespaces/default/pods/{name}",
            delete(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth != format!("Bearer {EXPECTED_SA_TOKEN}") {
                    return (StatusCode::UNAUTHORIZED, r#"{"status":"Failure"}"#);
                }
                (StatusCode::OK, r#"{"status":"Success"}"#)
            }),
        );

    let mock_k8s_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock k8s");
    let mock_k8s_port = mock_k8s_listener.local_addr().expect("k8s addr").port();
    let mock_k8s_task = tokio::spawn(async move {
        let _ = axum::serve(mock_k8s_listener, mock_k8s_app).await;
    });

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://127.0.0.1:{}", http_addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-k8s-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "k8s-e2e-node".into(),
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
    let admin_user = format!("k8s_admin_{suffix}");
    let admin_pass = "K8sAdmin#2026";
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

    // 1. Register Kubernetes cluster asset + Vault-sealed ServiceAccount Bearer Token
    let cluster_name = format!("gpu-k8s-{suffix}");
    let asset: AssetDto = client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: cluster_name.clone(),
            protocol: AssetProtocol::K8s,
            host: "http://127.0.0.1".into(),
            port: mock_k8s_port,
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
        .expect("create k8s asset")
        .error_for_status()
        .expect("create k8s asset 200")
        .json()
        .await
        .expect("parse k8s asset");

    client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "picket-readonly-sa".into(),
            secret_type: SecretType::BearerToken,
            secret_plaintext: Some(EXPECTED_SA_TOKEN.into()),
        })
        .send()
        .await
        .expect("create sa account")
        .error_for_status()
        .expect("create sa account 200");

    // 2. Grant Cedar `k8s:read` ONLY (no `k8s:write`)
    client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-k8s-read-{suffix}"),
            description: "Allow read-only K8s API access".into(),
            cedar_text: format!(
                "permit(\n  principal,\n  action == Picket::Action::\"k8s:read\",\n  resource\n) when {{\n  resource.name == \"{cluster_name}\"\n}};"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("create policy 200");

    // 3. Download generated kubeconfig and extract Picket Bearer token
    let kubeconfig = client
        .get(format!("{base_http}/api/v1/k8s/{}/kubeconfig", asset.id))
        .send()
        .await
        .expect("get kubeconfig")
        .error_for_status()
        .expect("kubeconfig 200")
        .text()
        .await
        .expect("kubeconfig text");
    assert!(kubeconfig.contains(&format!("/api/v1/k8s/{}", asset.id)));
    let bearer_token = kubeconfig
        .lines()
        .find_map(|l| l.trim().strip_prefix("token:"))
        .map(str::trim)
        .expect("token line in kubeconfig")
        .to_owned();
    assert!(!bearer_token.is_empty());

    // 4. Act like `kubectl`: cookie-less HTTP client using `Authorization: Bearer <token>`
    let kubectl = reqwest::Client::new();
    let pods_resp = kubectl
        .get(format!(
            "{base_http}/api/v1/k8s/{}/api/v1/namespaces/default/pods",
            asset.id
        ))
        .bearer_auth(&bearer_token)
        .send()
        .await
        .expect("GET pods via proxy");
    assert_eq!(pods_resp.status(), reqwest::StatusCode::OK);
    let pods_body = pods_resp.text().await.expect("pods body");
    assert!(
        pods_body.contains("gpu-worker-1"),
        "expected pod list from upstream mock K8s, got: {pods_body}"
    );

    // 5. Write API call (`DELETE`) must be denied by Cedar (`k8s:write` not permitted)
    let del_resp = kubectl
        .delete(format!(
            "{base_http}/api/v1/k8s/{}/api/v1/namespaces/default/pods/gpu-worker-1",
            asset.id
        ))
        .bearer_auth(&bearer_token)
        .send()
        .await
        .expect("DELETE pod via proxy");
    assert_eq!(del_resp.status(), reqwest::StatusCode::FORBIDDEN);

    tokio::time::sleep(Duration::from_millis(300)).await;

    // 6. Verify K8s session & k8s_api command audit row persisted in PostgreSQL
    let cmd_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM session_commands sc \
         JOIN sessions s ON s.id = sc.session_id \
         WHERE s.asset_id = $1 AND sc.channel_type = 'k8s_api'",
    )
    .bind(asset.id)
    .fetch_one(&state.pool)
    .await
    .expect("query k8s_api commands");
    assert!(cmd_count >= 1, "expected audited k8s_api command");

    mock_k8s_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
