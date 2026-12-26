use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use picket_api_types::{
    LoginRequest, LoginResponse, PasskeyCredentialDto, PasskeyLoginFinishRequest,
    PasskeyLoginStartRequest, PasskeyLoginStartResponse, PasskeyRegisterFinishRequest,
    PasskeyRegisterStartResponse,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_iam::COSE_ALG_ES256;
use picket_server::{AppState, build_router};
use serde_json::json;
use sha2::{Digest, Sha256};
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

fn build_auth_data(rp_id: &str, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(0x05); // UP | UV flags
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

#[tokio::test]
async fn passkey_register_passwordless_login_sign_count_clone_protection_and_delete() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live Passkey E2E test: .env not present");
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-passkey-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "passkey-e2e-node".into(),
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
    let username = format!("passkey_user_{suffix}");
    let pass = "PasskeyInit#2026";
    let pw_hash = picket_iam::hash_password(pass).expect("hash");

    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'member')",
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
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // 1. Login once with password to bind a hardware Passkey
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("client");
    client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: username.clone(),
            password: pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login")
        .error_for_status()
        .expect("login 200");

    // 2. Start Passkey registration -> generate a simulated ES256 P-256 hardware authenticator
    let reg_start: PasskeyRegisterStartResponse = client
        .post(format!("{base_http}/api/v1/auth/passkey/register/start"))
        .send()
        .await
        .expect("reg start")
        .error_for_status()
        .expect("reg start 200")
        .json()
        .await
        .expect("parse reg start");
    assert_eq!(reg_start.rp_id, "127.0.0.1");

    let mut sk_bytes = [0u8; 32];
    rand::fill(&mut sk_bytes);
    let signing_key = SigningKey::from_bytes(&sk_bytes.into()).expect("p256 key");
    let spki_der = signing_key
        .verifying_key()
        .to_public_key_der()
        .expect("spki");

    let mut cred_id_bytes = [0u8; 24];
    rand::fill(&mut cred_id_bytes);
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id_bytes);

    let reg_client_data = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": reg_start.challenge,
        "origin": base_http,
    }))
    .expect("clientDataJSON");
    let reg_auth_data = build_auth_data(&reg_start.rp_id, 1);

    let registered: PasskeyCredentialDto = client
        .post(format!("{base_http}/api/v1/auth/passkey/register/finish"))
        .json(&PasskeyRegisterFinishRequest {
            label: "YubiKey 5C Test".into(),
            credential_id_b64: cred_id_b64.clone(),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(&reg_client_data),
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&reg_auth_data),
            public_key_spki_b64: URL_SAFE_NO_PAD.encode(spki_der.as_bytes()),
            public_key_alg: COSE_ALG_ES256,
        })
        .send()
        .await
        .expect("reg finish")
        .error_for_status()
        .expect("reg finish 200")
        .json()
        .await
        .expect("parse passkey dto");
    assert_eq!(registered.label, "YubiKey 5C Test");
    assert_eq!(registered.sign_count, 1);

    // 3. Passwordless login from a brand-new unauthenticated HTTP client using ONLY the Passkey!
    let fresh_client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("fresh client");
    let login_start: PasskeyLoginStartResponse = fresh_client
        .post(format!("{base_http}/api/v1/auth/passkey/login/start"))
        .json(&PasskeyLoginStartRequest {
            username: Some(username.clone()),
        })
        .send()
        .await
        .expect("login start")
        .error_for_status()
        .expect("login start 200")
        .json()
        .await
        .expect("parse login start");
    assert!(login_start.allow_credential_ids.contains(&cred_id_b64));

    let login_client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": login_start.challenge,
        "origin": base_http,
    }))
    .expect("login clientDataJSON");
    let login_auth_data = build_auth_data(&login_start.rp_id, 2);
    let mut signed_msg = Vec::new();
    signed_msg.extend_from_slice(&login_auth_data);
    signed_msg.extend_from_slice(&Sha256::digest(&login_client_data));
    let sig: P256Signature = signing_key.sign(&signed_msg);

    let login_resp: LoginResponse = fresh_client
        .post(format!("{base_http}/api/v1/auth/passkey/login/finish"))
        .json(&PasskeyLoginFinishRequest {
            credential_id_b64: cred_id_b64.clone(),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(&login_client_data),
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&login_auth_data),
            signature_b64: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        })
        .send()
        .await
        .expect("login finish")
        .error_for_status()
        .expect("login finish 200")
        .json()
        .await
        .expect("parse login resp");
    assert!(login_resp.authenticated);
    assert!(!login_resp.mfa_required);
    assert_eq!(login_resp.user.expect("user").username, username);

    // 4. Anti-clone detection: stale sign_count (= 2, not > 2) MUST be rejected with 403!
    let clone_start: PasskeyLoginStartResponse = fresh_client
        .post(format!("{base_http}/api/v1/auth/passkey/login/start"))
        .json(&PasskeyLoginStartRequest {
            username: Some(username.clone()),
        })
        .send()
        .await
        .expect("clone start")
        .error_for_status()
        .expect("clone start 200")
        .json()
        .await
        .expect("parse clone start");
    let clone_client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": clone_start.challenge,
        "origin": base_http,
    }))
    .expect("clone clientDataJSON");
    let stale_auth_data = build_auth_data(&clone_start.rp_id, 2); // did NOT advance!
    let mut clone_msg = Vec::new();
    clone_msg.extend_from_slice(&stale_auth_data);
    clone_msg.extend_from_slice(&Sha256::digest(&clone_client_data));
    let clone_sig: P256Signature = signing_key.sign(&clone_msg);

    let clone_status = fresh_client
        .post(format!("{base_http}/api/v1/auth/passkey/login/finish"))
        .json(&PasskeyLoginFinishRequest {
            credential_id_b64: cred_id_b64.clone(),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(&clone_client_data),
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&stale_auth_data),
            signature_b64: URL_SAFE_NO_PAD.encode(clone_sig.to_der().as_bytes()),
        })
        .send()
        .await
        .expect("clone finish")
        .status();
    assert_eq!(clone_status, reqwest::StatusCode::FORBIDDEN);

    // 5. Verify Passkey list and deletion on authenticated session
    let list: Vec<PasskeyCredentialDto> = fresh_client
        .get(format!("{base_http}/api/v1/auth/passkeys"))
        .send()
        .await
        .expect("list passkeys")
        .error_for_status()
        .expect("list 200")
        .json()
        .await
        .expect("parse list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].sign_count, 2);

    fresh_client
        .delete(format!(
            "{base_http}/api/v1/auth/passkeys/{}",
            registered.id
        ))
        .send()
        .await
        .expect("delete passkey")
        .error_for_status()
        .expect("delete 204");

    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
