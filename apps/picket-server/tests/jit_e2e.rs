use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use picket_api_types::{
    AccessRequestDto, AccessRequestStatus, AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv,
    AssetProtocol, CreateAccessRequestPayload, CreateAssetAccountRequest, CreateAssetRequest,
    CreateTicketRequest, CreateTicketResponse, CreateWebhookChannelRequest,
    DecideAccessRequestPayload, LoginRequest, SecretType, UpsertPolicyRequest, WebhookChannelDto,
    WebhookProvider,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_jit::compute_hmac_sha256_hex;
use picket_server::{AppState, build_router};
use tokio::net::TcpListener;
use tokio::time::timeout;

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
async fn jit_approval_workflow_self_approval_block_cedar_enforcement_and_hmac_webhook() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live JIT E2E test: .env not present");
        return;
    };

    type WebhookCapture = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;
    // Start local mock HMAC webhook receiver
    let received_webhooks: WebhookCapture = Arc::new(Mutex::new(Vec::new()));
    let hook_store = received_webhooks.clone();
    let hook_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock webhook");
    let hook_addr = hook_listener.local_addr().expect("hook addr");
    let hook_app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let store = hook_store.clone();
            async move {
                let evt = headers
                    .get("x-picket-event")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let sig = headers
                    .get("x-picket-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                if let Ok(mut guard) = store.lock() {
                    guard.push((evt, sig, body.to_vec()));
                }
                StatusCode::OK
            }
        }),
    );
    let hook_task = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    // Start picket-server
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let addr = listener.local_addr().expect("server addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-jit-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("create rec dir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "jit-e2e-node".into(),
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

    // Create isolated Admin A (approver), Admin B (self-approval test), and Member C (requester)
    let admin_a = format!("jit_approver_{suffix}");
    let member_c = format!("jit_sre_{suffix}");
    let pass = "JitPass#2026";
    let pw_hash = picket_iam::hash_password(pass).expect("hash");

    let admin_a_id = new_id_v7();
    let member_c_id = new_id_v7();
    for (id, uname, role) in [
        (admin_a_id, admin_a.as_str(), "admin"),
        (member_c_id, member_c.as_str(), "member"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
             VALUES ($1, $2, $3, 'human', $4, 'active', $5)",
        )
        .bind(id)
        .bind(uname)
        .bind(format!("{uname}@picket.test"))
        .bind(&pw_hash)
        .bind(role)
        .execute(&state.pool)
        .await
        .expect("insert test user");
    }

    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let admin_client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("admin client");
    let member_client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("member client");

    admin_client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_a.clone(),
            password: pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("admin login")
        .error_for_status()
        .expect("admin login 200");

    member_client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: member_c.clone(),
            password: pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("member login")
        .error_for_status()
        .expect("member login 200");

    // 1. Configure Generic HMAC-SHA256 webhook pointing to our mock receiver
    let webhook_secret = format!("jit-secret-{suffix}");
    let created_hook: WebhookChannelDto = admin_client
        .post(format!("{base_http}/api/v1/webhooks"))
        .json(&CreateWebhookChannelRequest {
            name: format!("jit-hook-{suffix}"),
            provider: WebhookProvider::Generic,
            webhook_url: format!("http://127.0.0.1:{}/hook", hook_addr.port()),
            signing_secret: Some(webhook_secret.clone()),
        })
        .send()
        .await
        .expect("create webhook")
        .error_for_status()
        .expect("create webhook 200")
        .json()
        .await
        .expect("parse webhook");
    assert!(created_hook.has_signing_secret);

    // 2. Create a production asset + account
    let prod_asset_name = format!("prod-gpu-jit-{suffix}");
    let asset: AssetDto = admin_client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: prod_asset_name.clone(),
            protocol: AssetProtocol::Ssh,
            host: "127.0.0.1".into(),
            port: 2223,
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
        .expect("create prod asset")
        .error_for_status()
        .expect("create asset 200")
        .json()
        .await
        .expect("parse asset");

    let account: AssetAccountDto = admin_client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "ops".into(),
            secret_type: SecretType::NoneCa,
            secret_plaintext: None,
        })
        .send()
        .await
        .expect("create account")
        .error_for_status()
        .expect("create account 200")
        .json()
        .await
        .expect("parse account");

    // 3. Create Cedar policy that permits `member_c` on `prod_asset_name` ONLY when `context.has_approved_ticket == true`
    let cedar_policy = format!(
        r#"permit(
    principal,
    action == Picket::Action::"ssh:connect",
    resource
) when {{
    principal.username == "{member_c}" &&
    resource.name == "{prod_asset_name}" &&
    context.has_approved_ticket == true
}};"#
    );
    admin_client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("jit-prod-gate-{suffix}"),
            description: "Require approved JIT ticket for prod access".into(),
            cedar_text: cedar_policy,
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("create policy 200");

    // 4. Before JIT approval, member_c requesting a connection ticket MUST be denied (403)
    let denied_status = member_client
        .post(format!("{base_http}/api/v1/sessions/ticket"))
        .json(&CreateTicketRequest {
            asset_id: asset.id,
            asset_account_id: account.id,
        })
        .send()
        .await
        .expect("ticket before jit")
        .status();
    assert_eq!(denied_status, reqwest::StatusCode::FORBIDDEN);

    // 5. Verify self-approval is strictly forbidden: admin_a submits a request and tries to approve it
    let admin_self_req: AccessRequestDto = admin_client
        .post(format!("{base_http}/api/v1/jit/requests"))
        .json(&CreateAccessRequestPayload {
            asset_id: asset.id,
            os_username: "ops".into(),
            action: "ssh:connect".into(),
            reason: "Testing self-approval guard".into(),
            duration_mins: 30,
        })
        .send()
        .await
        .expect("admin submit jit")
        .error_for_status()
        .expect("admin submit 200")
        .json()
        .await
        .expect("parse admin req");
    let self_approve_status = admin_client
        .post(format!(
            "{base_http}/api/v1/jit/requests/{}/approve",
            admin_self_req.id
        ))
        .json(&DecideAccessRequestPayload {
            note: "trying to approve myself".into(),
        })
        .send()
        .await
        .expect("self approve attempt")
        .status();
    assert_eq!(self_approve_status, reqwest::StatusCode::FORBIDDEN);

    // 6. Member C submits a JIT request for 30 minutes
    let jit_req: AccessRequestDto = member_client
        .post(format!("{base_http}/api/v1/jit/requests"))
        .json(&CreateAccessRequestPayload {
            asset_id: asset.id,
            os_username: "ops".into(),
            action: "ssh:connect".into(),
            reason: "INC-2026-042 GPU driver diagnostics".into(),
            duration_mins: 30,
        })
        .send()
        .await
        .expect("member submit jit")
        .error_for_status()
        .expect("member submit 200")
        .json()
        .await
        .expect("parse member req");
    assert_eq!(jit_req.status, AccessRequestStatus::Pending);

    // 7. Admin A approves Member C's JIT request
    let approved: AccessRequestDto = admin_client
        .post(format!(
            "{base_http}/api/v1/jit/requests/{}/approve",
            jit_req.id
        ))
        .json(&DecideAccessRequestPayload {
            note: "Approved for incident triage".into(),
        })
        .send()
        .await
        .expect("admin approve")
        .error_for_status()
        .expect("admin approve 200")
        .json()
        .await
        .expect("parse approved");
    assert_eq!(approved.status, AccessRequestStatus::Approved);
    assert!(approved.expires_at.is_some());

    // 8. Member C now succeeds requesting a connection ticket!
    let ticket: CreateTicketResponse = member_client
        .post(format!("{base_http}/api/v1/sessions/ticket"))
        .json(&CreateTicketRequest {
            asset_id: asset.id,
            asset_account_id: account.id,
        })
        .send()
        .await
        .expect("ticket after jit")
        .error_for_status()
        .expect("ticket after jit 200")
        .json()
        .await
        .expect("parse ticket");
    assert!(!ticket.ticket.is_empty());

    // 9. Admin A revokes the JIT ticket -> Member C is immediately denied again (403)!
    let revoked: AccessRequestDto = admin_client
        .post(format!(
            "{base_http}/api/v1/jit/requests/{}/revoke",
            jit_req.id
        ))
        .json(&DecideAccessRequestPayload {
            note: "Incident closed early".into(),
        })
        .send()
        .await
        .expect("admin revoke")
        .error_for_status()
        .expect("admin revoke 200")
        .json()
        .await
        .expect("parse revoked");
    assert_eq!(revoked.status, AccessRequestStatus::Revoked);

    let after_revoke_status = member_client
        .post(format!("{base_http}/api/v1/sessions/ticket"))
        .json(&CreateTicketRequest {
            asset_id: asset.id,
            asset_account_id: account.id,
        })
        .send()
        .await
        .expect("ticket after revoke")
        .status();
    assert_eq!(after_revoke_status, reqwest::StatusCode::FORBIDDEN);

    // 10. Verify HMAC-SHA256 webhook delivery was received and signature matches!
    timeout(Duration::from_secs(5), async {
        loop {
            let has_approved = received_webhooks
                .lock()
                .map(|g| g.iter().any(|(evt, _, _)| evt == "jit.approved"))
                .unwrap_or(false);
            if has_approved {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("should receive jit.approved webhook");

    {
        let guard = received_webhooks.lock().expect("lock webhooks");
        let (_, sig, body) = guard
            .iter()
            .find(|(evt, _, _)| evt == "jit.approved")
            .expect("approved webhook entry");
        let expected_sig = format!(
            "sha256={}",
            compute_hmac_sha256_hex(webhook_secret.as_bytes(), body).expect("hmac")
        );
        assert_eq!(sig, &expected_sig);
    }

    // Cleanup webhook channel so future tests don't hit a dead local port
    admin_client
        .delete(format!("{base_http}/api/v1/webhooks/{}", created_hook.id))
        .send()
        .await
        .expect("delete webhook")
        .error_for_status()
        .expect("delete webhook 204");

    server_task.abort();
    hook_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
