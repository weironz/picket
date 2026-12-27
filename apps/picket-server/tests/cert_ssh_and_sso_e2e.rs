//! Phase 5 Step 31 E2E test:
//! 1. Short-lived client OpenSSH certificate issuance (`POST /api/v1/auth/ssh-cert`) +
//!    passwordless native SSH gateway authentication (`auth_openssh_certificate`) + forged CA rejection.
//! 2. Full DB-backed OIDC/SSO Authorization Code + PKCE callback login flow against a local mock IdP
//!    (`GET /api/v1/auth/oidc/providers`, `/login/{id}`, `/callback/{id}`) + JIT user provisioning.
//! 3. Enterprise directory synchronization (`POST /api/v1/sso/providers/{id}/sync`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::Query;
use axum::routing::{get, post};
use axum::{Json, Router};
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, CreateSsoProviderRequest, DirectorySyncRequest, DirectorySyncResponse,
    DirectorySyncUser, IssueSshCertRequest, IssueSshCertResponse, LoginRequest, LoginResponse,
    PublicSsoProviderDto, SecretType, SsoProviderDto, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig};
use picket_gateway_ssh::SshGatewayServer;
use picket_server::{AppState, build_router};
use russh::keys::ssh_key::certificate::{Builder as CertBuilder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey};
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
        .unwrap_or_else(|| MasterKey::from_bytes([0x51; 32]))
}

struct TestSshClient;
impl russh::client::Handler for TestSshClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test]
async fn short_lived_client_ssh_cert_and_real_oidc_sso_flow_e2e() {
    let suffix = &Uuid::now_v7().to_string()[..8];
    let rec_dir = std::env::temp_dir().join(format!("picket-s31-{suffix}"));
    let _ = std::fs::create_dir_all(&rec_dir);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://{http_addr}");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: format!("picket-s31-{suffix}"),
        public_url: base_http.clone(),
        http_bind: http_addr,
        ssh_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        database_url: Some(test_database_url()),
        master_key: Some(test_master_key()),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: format!("s31admin_{suffix}"),
        init_admin_password: Some("Step31#Pass!".into()),
        session_idle_timeout_secs: 3600,
    };

    let state = AppState::init(&cfg).await.expect("init AppState");
    let admin_user = format!("s31admin_{suffix}");
    let admin_pass = "Step31#Pass!";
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

    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let ssh_addr = ssh_listener.local_addr().expect("ssh addr");
    let ssh_gw = SshGatewayServer::new(state.ssh_gateway_deps());
    let ssh_task = tokio::spawn(async move {
        let _ = ssh_gw.serve_listener(&ssh_listener).await;
    });

    // Authenticated admin HTTP client
    let http = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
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

    // Seed SSH asset + Cedar policy allowing ssh:connect
    let asset_name = format!("s31-cert-host-{suffix}");
    let asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
            protocol: AssetProtocol::Ssh,
            host: "127.0.0.1".into(),
            port: 2223,
            auth_mode: AssetAuthMode::SshCa,
            agent_id: None,
            env: AssetEnv::Dev,
            host_key_fingerprint: None,
            custom_ca_pem: None,
            pqc_mode: picket_api_types::PqcMode::default(),
            tags: BTreeMap::new(),
        })
        .send()
        .await
        .expect("create asset")
        .error_for_status()
        .expect("create asset 200")
        .json()
        .await
        .expect("asset json");

    http.post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "ops".into(),
            secret_type: SecretType::NoneCa,
            secret_plaintext: None,
        })
        .send()
        .await
        .expect("create account")
        .error_for_status()
        .expect("create account 200");

    let _ = http
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("s31-allow-ssh-{suffix}"),
            description: "allow cert ssh test".into(),
            cedar_text: format!(
                r#"permit(principal == Picket::User::"{admin_user}", action == Picket::Action::"ssh:connect", resource) when {{ resource.env == "dev" }};"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy");

    // === 1. Issue short-lived client OpenSSH cert & passwordless auth against SSH gateway ===
    let client_key = {
        let mut rng = rand::rng();
        PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("client key")
    };
    let pub_openssh = client_key.public_key().to_openssh().expect("pub openssh");

    let issued: IssueSshCertResponse = http
        .post(format!("{base_http}/api/v1/auth/ssh-cert"))
        .json(&IssueSshCertRequest {
            public_key: pub_openssh,
            ttl_secs: Some(3600),
        })
        .send()
        .await
        .expect("issue ssh cert")
        .error_for_status()
        .expect("issue ssh cert 200")
        .json()
        .await
        .expect("cert json");

    assert_eq!(issued.principal, admin_user);
    assert!(issued.key_id.starts_with("picket-client:"));

    let cert = Certificate::from_openssh(&issued.certificate).expect("parse openssh cert");
    let ssh_cfg = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect(ssh_cfg.clone(), ssh_addr, TestSshClient)
        .await
        .expect("connect ssh gw");
    let auth_res = handle
        .authenticate_openssh_cert(
            format!("{admin_user}+{asset_name}+ops"),
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(client_key.clone()), None),
            cert,
        )
        .await
        .expect("cert auth rpc");
    assert!(
        auth_res.success(),
        "passwordless client SSH cert authentication must succeed"
    );

    // Negative test: a certificate signed by an untrusted CA must be rejected
    let rogue_ca = {
        let mut rng = rand::rng();
        PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("rogue ca")
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let mut rogue_builder = CertBuilder::new(
        vec![0x99; 32],
        client_key.public_key().key_data().clone(),
        now - 30,
        now + 3600,
    )
    .expect("rogue builder");
    rogue_builder
        .cert_type(CertType::User)
        .and_then(|b| b.key_id("picket-client:forged"))
        .and_then(|b| b.valid_principal(&admin_user))
        .expect("rogue fields");
    let rogue_cert = rogue_builder.sign(&rogue_ca).expect("rogue sign");

    let mut handle2 = russh::client::connect(ssh_cfg, ssh_addr, TestSshClient)
        .await
        .expect("connect ssh gw 2");
    let rogue_res = handle2
        .authenticate_openssh_cert(
            format!("{admin_user}+{asset_name}+ops"),
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
            rogue_cert,
        )
        .await
        .expect("rogue auth rpc");
    assert!(
        !rogue_res.success(),
        "forged untrusted CA certificate must be rejected"
    );

    // === 2. Full real OIDC Authorization Code + PKCE callback login against local Mock IdP ===
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind idp");
    let idp_addr = idp_listener.local_addr().expect("idp addr");
    let idp_base = format!("http://{idp_addr}");
    let oidc_sub = format!("sub-oidc-{suffix}");
    let oidc_user = format!("sso_user_{suffix}");
    let oidc_email = format!("{oidc_user}@corp.example");

    let idp_base_disc = idp_base.clone();
    let sub_c = oidc_sub.clone();
    let user_c = oidc_user.clone();
    let email_c = oidc_email.clone();
    let idp_router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let b = idp_base_disc.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": b,
                        "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"),
                        "userinfo_endpoint": format!("{b}/userinfo"),
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(|| async {
                Json(serde_json::json!({
                    "access_token": "mock-access-token-123",
                    "token_type": "Bearer",
                }))
            }),
        )
        .route(
            "/userinfo",
            get(move || {
                let s = sub_c.clone();
                let u = user_c.clone();
                let e = email_c.clone();
                async move {
                    Json(serde_json::json!({
                        "sub": s,
                        "preferred_username": u,
                        "email": e,
                    }))
                }
            }),
        )
        .route(
            "/authorize",
            get(|Query(q): Query<BTreeMap<String, String>>| async move { Json(q) }),
        );
    let idp_task = tokio::spawn(async move {
        let _ = axum::serve(idp_listener, idp_router).await;
    });

    let provider: SsoProviderDto = http
        .post(format!("{base_http}/api/v1/sso/providers"))
        .json(&CreateSsoProviderRequest {
            name: format!("MockKeycloak-{suffix}"),
            provider_type: "keycloak".into(),
            issuer_url: idp_base.clone(),
            client_id: "picket-test-client".into(),
            client_secret: "picket-super-secret".into(),
            redirect_url: None,
            default_role: "auditor".into(),
            auto_provision: true,
        })
        .send()
        .await
        .expect("create sso provider")
        .error_for_status()
        .expect("create sso 200")
        .json()
        .await
        .expect("sso dto");

    // Public SSO list endpoint (unauthenticated) must expose it
    let anon = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("anon client");
    let pub_providers: Vec<PublicSsoProviderDto> = anon
        .get(format!("{base_http}/api/v1/auth/oidc/providers"))
        .send()
        .await
        .expect("public providers")
        .error_for_status()
        .expect("public 200")
        .json()
        .await
        .expect("public json");
    assert!(pub_providers.iter().any(|p| p.id == provider.id));

    // Begin OIDC login -> 307 redirect to Mock IdP with PKCE challenge + state
    let login_redir = anon
        .get(format!(
            "{base_http}/api/v1/auth/oidc/login/{}",
            provider.id
        ))
        .send()
        .await
        .expect("oidc login");
    assert!(login_redir.status().is_redirection());
    let loc = login_redir
        .headers()
        .get("location")
        .expect("location header")
        .to_str()
        .expect("loc str");
    let parsed_loc = reqwest::Url::parse(loc).expect("parse auth url");
    let state_param = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.to_string())
        .expect("state query param");

    // Complete OIDC callback -> sets picket_session cookie & redirects to /workspace
    let cb_resp = anon
        .get(format!(
            "{base_http}/api/v1/auth/oidc/callback/{}?code=mock-code-xyz&state={state_param}",
            provider.id
        ))
        .send()
        .await
        .expect("oidc callback");
    assert!(cb_resp.status().is_redirection());
    assert_eq!(
        cb_resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("/workspace")
    );

    let me: LoginResponse = anon
        .get(format!("{base_http}/api/v1/auth/me"))
        .send()
        .await
        .expect("oidc me")
        .error_for_status()
        .expect("oidc me 200")
        .json()
        .await
        .expect("me json");
    let provisioned = me.user.expect("provisioned sso user");
    assert_eq!(provisioned.username, oidc_user);
    assert_eq!(provisioned.role.as_str(), "auditor");

    // === 3. Enterprise Directory Sync (`POST /api/v1/sso/providers/{id}/sync`) ===
    let sync_user = format!("dir_sync_{suffix}");
    let sync1: DirectorySyncResponse = http
        .post(format!(
            "{base_http}/api/v1/sso/providers/{}/sync",
            provider.id
        ))
        .json(&DirectorySyncRequest {
            users: vec![DirectorySyncUser {
                username: sync_user.clone(),
                email: Some(format!("{sync_user}@corp.example")),
                role: Some("member".into()),
                status: Some("active".into()),
                oidc_subject: Some(format!("dir-sub-{suffix}")),
            }],
        })
        .send()
        .await
        .expect("sync 1")
        .error_for_status()
        .expect("sync 1 200")
        .json()
        .await
        .expect("sync 1 json");
    assert_eq!(sync1.created, 1);

    let sync2: DirectorySyncResponse = http
        .post(format!(
            "{base_http}/api/v1/sso/providers/{}/sync",
            provider.id
        ))
        .json(&DirectorySyncRequest {
            users: vec![DirectorySyncUser {
                username: sync_user.clone(),
                email: None,
                role: Some("member".into()),
                status: Some("disabled".into()),
                oidc_subject: None,
            }],
        })
        .send()
        .await
        .expect("sync 2")
        .error_for_status()
        .expect("sync 2 200")
        .json()
        .await
        .expect("sync 2 json");
    assert_eq!(sync2.disabled, 1);

    idp_task.abort();
    ssh_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
