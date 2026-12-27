//! Phase 7 Warpgate Parity verification tests:
//! 1) Pure-Rust RFB 3.8 + RFC 6143 DES VNC Auth handshake against mock TCP VNC server
//! 2) External Secret Providers (HashiCorp Vault/OpenBao KV v2 & Infisical v3) + custom CA PEM
//! 3) Post-Quantum Cryptography (PQC) SSH KEX modes (`default` / `preferred` / `required`)
//! 4) Pure-Rust SigV4 `ensure_bucket_exists` against live RustFS (skipped if unreachable)
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use picket_api_types::ExternalSecretProviderType;
use picket_gateway_ssh::pqc_kex_algorithm_names;
use picket_gateway_vnc::{encrypt_vnc_challenge, exchange_init, perform_client_handshake};
use picket_vault::{
    ExternalProviderConfig, build_http_client_with_custom_ca, fetch_external_secret,
    test_external_provider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn vnc_rfb_3_8_des_auth_handshake_succeeds_and_rejects_wrong_password() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let challenge = [
        0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0,
        0x01,
    ];
    let expected = encrypt_vnc_challenge("vncpass1", &challenge);

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"RFB 003.008\n").await.unwrap();
            let mut client_ver = [0u8; 12];
            sock.read_exact(&mut client_ver).await.unwrap();
            assert_eq!(&client_ver, b"RFB 003.008\n");
            // Offer VNC Auth (type 2)
            sock.write_all(&[1, 2]).await.unwrap();
            let chosen = sock.read_u8().await.unwrap();
            assert_eq!(chosen, 2);
            sock.write_all(&challenge).await.unwrap();
            let mut resp = [0u8; 16];
            sock.read_exact(&mut resp).await.unwrap();
            if resp == expected {
                sock.write_all(&0u32.to_be_bytes()).await.unwrap();
                let _shared = sock.read_u8().await.unwrap();
                // ServerInit: 1024x768, 32bpp, name = "mock-desktop"
                let mut init = vec![0u8; 24];
                init[0..2].copy_from_slice(&1024u16.to_be_bytes());
                init[2..4].copy_from_slice(&768u16.to_be_bytes());
                init[4] = 32;
                init[5] = 24;
                let name = b"mock-desktop";
                init[20..24].copy_from_slice(&(name.len() as u32).to_be_bytes());
                init.extend_from_slice(name);
                sock.write_all(&init).await.unwrap();
            } else {
                sock.write_all(&1u32.to_be_bytes()).await.unwrap();
                let reason = b"bad vnc password";
                sock.write_all(&(reason.len() as u32).to_be_bytes())
                    .await
                    .unwrap();
                sock.write_all(reason).await.unwrap();
            }
        }
    });

    // 1) Valid password succeeds
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let hs = perform_client_handshake(&mut c1, Some("vncpass1"))
        .await
        .expect("valid VNC DES auth must succeed");
    assert_eq!(hs.security_type, 2);
    let init = exchange_init(&mut c1, true).await.unwrap();
    assert_eq!(init.width, 1024);
    assert_eq!(init.height, 768);
    assert_eq!(init.name, "mock-desktop");

    // 2) Wrong password fails cleanly
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let err = perform_client_handshake(&mut c2, Some("wrongpwd"))
        .await
        .expect_err("wrong VNC password must be rejected");
    assert!(err.to_string().contains("bad vnc password"));

    server_task.await.unwrap();
}

#[derive(Clone)]
struct MockSecretState;

async fn mock_vault_health(headers: HeaderMap) -> StatusCode {
    if headers.get("x-vault-token").is_some() {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    }
}

async fn mock_vault_kv2(
    State(_): State<MockSecretState>,
    headers: HeaderMap,
    Path((_mount, _path)): Path<(String, String)>,
) -> (StatusCode, Json<serde_json::Value>) {
    if headers.get("x-vault-token").and_then(|v| v.to_str().ok()) != Some("vault-tok-1") {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({})));
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": { "data": { "root_pass": "vault-managed-secret-42" } }
        })),
    )
}

async fn mock_infisical_status() -> StatusCode {
    StatusCode::OK
}

async fn mock_infisical_secret(
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> (StatusCode, Json<serde_json::Value>) {
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer inf-tok-1") {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
    }
    assert_eq!(q.get("workspaceId").map(String::as_str), Some("ws-123"));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "secret": {
                "secretKey": key,
                "secretValue": "infisical-managed-secret-99"
            }
        })),
    )
}

#[tokio::test]
async fn external_secret_managers_vault_openbao_infisical_work_end_to_end() {
    let app = Router::new()
        .route("/v1/sys/health", get(mock_vault_health))
        .route("/v1/{mount}/data/{*path}", get(mock_vault_kv2))
        .route("/api/status", get(mock_infisical_status))
        .route("/api/v3/secrets/raw/{key}", get(mock_infisical_secret))
        .with_state(MockSecretState);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    // Vault / OpenBao KV v2
    let vault_cfg = ExternalProviderConfig {
        slug: "openbao-prod".into(),
        provider_type: ExternalSecretProviderType::Openbao,
        base_url: base_url.clone(),
        mount_or_workspace: "secret".into(),
        environment: "prod".into(),
        secret_path: "pam/ssh".into(),
        namespace: Some("ops".into()),
        token: "vault-tok-1".into(),
        custom_ca_pem: None,
    };
    assert!(test_external_provider(&vault_cfg).await.is_ok());
    let val = fetch_external_secret(&vault_cfg, "root_pass", None)
        .await
        .unwrap();
    assert_eq!(val.expose_str(), "vault-managed-secret-42");

    // Infisical v3
    let inf_cfg = ExternalProviderConfig {
        slug: "inf-prod".into(),
        provider_type: ExternalSecretProviderType::Infisical,
        base_url,
        mount_or_workspace: "ws-123".into(),
        environment: "prod".into(),
        secret_path: "/".into(),
        namespace: None,
        token: "inf-tok-1".into(),
        custom_ca_pem: None,
    };
    assert!(test_external_provider(&inf_cfg).await.is_ok());
    let val2 = fetch_external_secret(&inf_cfg, "ssh_pass", None)
        .await
        .unwrap();
    assert_eq!(val2.expose_str(), "infisical-managed-secret-99");

    // Custom CA PEM rejection check
    assert!(build_http_client_with_custom_ca(Some("INVALID PEM"), Duration::from_secs(5)).is_err());

    server.abort();
}

#[test]
fn pqc_ssh_kex_modes_configure_mlkem_algorithms_correctly() {
    let classical = pqc_kex_algorithm_names("default");
    assert!(!classical.iter().any(|a| a.contains("mlkem")));

    let preferred = pqc_kex_algorithm_names("preferred");
    assert_eq!(preferred[0], "mlkem768x25519-sha256");
    assert!(preferred.iter().any(|a| a == "curve25519-sha256"));

    let required = pqc_kex_algorithm_names("required");
    assert!(!required.is_empty());
    assert!(required.iter().all(|a| a.contains("mlkem")));
}

#[tokio::test]
async fn rustfs_auto_bucket_creation_works_when_local_s3_is_running() {
    let health = reqwest::get("http://127.0.0.1:9000/health").await;
    if health.is_err() {
        return;
    }
    let res = picket_audit::storage::ensure_bucket_exists(
        "http://127.0.0.1:9000",
        "us-east-1",
        "picket-recordings",
        "picket_minio",
        "picket_minio_secret",
    )
    .await;
    assert!(res.is_ok(), "RustFS bucket init failed: {res:?}");
}
