//! Phase 5 Step 34 E2E test:
//! 1. Zero-Trust Internal Web Application Proxy (`/api/v1/web-apps` CRUD + `/app/{slug}/{*path}`):
//!    - Cedar `app:access` default-deny before policy -> allow after policy
//!    - Vault-encrypted upstream header injection + `X-Picket-User` propagation
//!    - Audit event recorded
//! 2. Fine-Grained Kubernetes API verb/namespace audit (`k8s_audit_events` + `GET /api/v1/audit/k8s`)
//! 3. Short-lived X.509 K8s client certificate + embedded kubeconfig (`POST /api/v1/k8s/{id}/client-cert`).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, CreateWebAppRequest, K8sAuditEventDto, K8sClientCertResponse, LoginRequest,
    SecretType, UpsertPolicyRequest, WebAppDto,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig};
use picket_server::{AppState, build_router};
use tokio::net::TcpListener;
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
        .unwrap_or_else(|| MasterKey::from_bytes([0x54; 32]))
}

#[tokio::test]
async fn zero_trust_web_app_proxy_and_k8s_verb_audit_cert_e2e() {
    let suffix = &Uuid::now_v7().to_string()[..8];
    let rec_dir = std::env::temp_dir().join(format!("picket-s34-{suffix}"));
    let _ = std::fs::create_dir_all(&rec_dir);

    // Mock internal web app (e.g., internal Grafana / Harbor)
    let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let app_addr = app_listener.local_addr().expect("app addr");
    let mock_app_router = Router::new().route(
        "/api/whoami",
        get(|headers: HeaderMap| async move {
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
            Json(serde_json::json!({
                "service": "internal-grafana",
                "picket_user": user,
                "injected_token": secret,
            }))
        }),
    );
    let mock_app_task = tokio::spawn(async move {
        let _ = axum::serve(app_listener, mock_app_router).await;
    });

    // Mock Kubernetes API server
    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind k8s");
    let k8s_addr = k8s_listener.local_addr().expect("k8s addr");
    let mock_k8s_router = Router::new().route(
        "/api/v1/namespaces/prod/pods",
        get(|| async { Json(serde_json::json!({ "kind": "PodList", "items": [] })) }),
    );
    let mock_k8s_task = tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, mock_k8s_router).await;
    });

    // Boot Picket server
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://{http_addr}");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: format!("picket-s34-{suffix}"),
        public_url: base_http.clone(),
        http_bind: http_addr,
        ssh_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        database_url: Some(test_database_url()),
        master_key: Some(test_master_key()),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: format!("s34admin_{suffix}"),
        init_admin_password: Some("Step34#Pass!".into()),
        session_idle_timeout_secs: 3600,
    };

    let state = AppState::init(&cfg).await.expect("init AppState");
    let admin_user = format!("s34admin_{suffix}");
    let admin_pass = "Step34#Pass!";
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

    // === 1. Zero-Trust Internal Web App Proxy ===
    let slug = format!("grafana-{suffix}");
    let mut inject = BTreeMap::new();
    inject.insert("X-Internal-Token".into(), "vault-secret-header-42".into());
    let web_app: WebAppDto = http
        .post(format!("{base_http}/api/v1/web-apps"))
        .json(&CreateWebAppRequest {
            name: format!("Grafana-{suffix}"),
            slug: slug.clone(),
            upstream_url: format!("http://{app_addr}"),
            agent_id: None,
            env: "staging".into(),
            description: "Internal Grafana".into(),
            inject_headers: inject,
        })
        .send()
        .await
        .expect("create web app")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("dto");
    assert_eq!(web_app.proxy_path, format!("/app/{slug}"));

    // Before Cedar `app:access` policy -> must be 403 Forbidden
    let denied = http
        .get(format!("{base_http}/app/{slug}/api/whoami"))
        .send()
        .await
        .expect("proxy denied");
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

    // Create Cedar policy permitting `app:access` + `k8s:read`
    http.post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("s34-app-k8s-{suffix}"),
            description: "allow app:access & k8s:read".into(),
            cedar_text: format!(
                r#"permit(principal == Picket::User::"{admin_user}", action in [Picket::Action::"app:access", Picket::Action::"k8s:read"], resource);"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("policy")
        .error_for_status()
        .expect("200");

    // After Cedar policy -> 200 OK with X-Picket-User & Vault-injected X-Internal-Token!
    let proxied: serde_json::Value = http
        .get(format!("{base_http}/app/{slug}/api/whoami"))
        .send()
        .await
        .expect("proxy allowed")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");
    assert_eq!(proxied["service"], "internal-grafana");
    assert_eq!(proxied["picket_user"], admin_user);
    assert_eq!(proxied["injected_token"], "vault-secret-header-42");

    // === 2. K8s Fine-Grained Verb/Namespace Audit & Short-Lived Client Cert ===
    let k8s_asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: format!("s34-k8s-{suffix}"),
            protocol: AssetProtocol::K8s,
            host: format!("http://127.0.0.1:{}", k8s_addr.port()),
            port: k8s_addr.port(),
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
        .expect("create k8s asset")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("json");

    http.post(format!(
        "{base_http}/api/v1/assets/{}/accounts",
        k8s_asset.id
    ))
    .json(&CreateAssetAccountRequest {
        os_username: "picket-sa".into(),
        secret_type: SecretType::BearerToken,
        secret_plaintext: Some("mock-sa-token".into()),
    })
    .send()
    .await
    .expect("create k8s sa")
    .error_for_status()
    .expect("200");

    let k8s_resp = http
        .get(format!(
            "{base_http}/api/v1/k8s/{}/api/v1/namespaces/prod/pods",
            k8s_asset.id
        ))
        .send()
        .await
        .expect("k8s proxy")
        .error_for_status()
        .expect("200");
    assert_eq!(k8s_resp.status(), reqwest::StatusCode::OK);

    let audit_rows: Vec<K8sAuditEventDto> = http
        .get(format!("{base_http}/api/v1/audit/k8s"))
        .send()
        .await
        .expect("k8s audit")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("audit json");
    assert!(
        audit_rows.iter().any(|e| {
            e.asset_id == k8s_asset.id
                && e.namespace == "prod"
                && e.resource_kind == "pods"
                && e.verb == "list"
                && e.status_code == 200
        }),
        "expected structured k8s_audit_events row, got: {audit_rows:?}"
    );

    let cert_resp: K8sClientCertResponse = http
        .post(format!(
            "{base_http}/api/v1/k8s/{}/client-cert",
            k8s_asset.id
        ))
        .send()
        .await
        .expect("issue k8s cert")
        .error_for_status()
        .expect("200")
        .json()
        .await
        .expect("cert json");
    assert!(cert_resp.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(
        cert_resp
            .kubeconfig_yaml
            .contains("client-certificate-data:")
    );

    mock_app_task.abort();
    mock_k8s_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
