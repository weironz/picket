use std::sync::Arc;

use picket_ca::{DEFAULT_AGENT_CERT_TTL_DAYS, X509CaService, pem_cert_sha256_hex};
use picket_core::{MasterKey, new_id_v7};
use picket_db::{connect_pool, run_migrations};
use picket_vault::VaultService;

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
async fn x509_ca_persists_across_restarts_and_issues_agent_certs() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live X.509 CA persistence test: .env not present");
        return;
    };

    let pool = connect_pool(&db_url).await.expect("connect test postgres");
    run_migrations(&pool).await.expect("run migrations");

    let master_key = Arc::new(MasterKey::from_hex(&master_hex).expect("parse PICKET_MASTER_KEY"));
    let vault = VaultService::init(pool.clone(), master_key)
        .await
        .expect("init vault");

    // First init creates or loads the Root CA from PostgreSQL.
    let ca1 = X509CaService::init(&pool, &vault)
        .await
        .expect("init x509 ca #1");
    let root_pem_1 = ca1.root_ca_cert_pem().await;
    let root_fp_1 = ca1.root_ca_fingerprint_sha256().await;
    assert!(root_pem_1.contains("BEGIN CERTIFICATE"));
    assert_eq!(root_fp_1.len(), 64);

    // Second init must load the exact same Root CA (persisted in ca_keypairs).
    let ca2 = X509CaService::init(&pool, &vault)
        .await
        .expect("init x509 ca #2");
    assert_eq!(ca2.root_ca_cert_pem().await, root_pem_1);
    assert_eq!(ca2.root_ca_fingerprint_sha256().await, root_fp_1);

    // Issue two distinct agent certificates and verify fingerprints & SPIFFE URI SAN.
    let agent_id_a = new_id_v7();
    let cert_a = ca2
        .issue_agent_cert(agent_id_a, "idc-gpu-subnet-01", DEFAULT_AGENT_CERT_TTL_DAYS)
        .await
        .expect("issue agent cert A");
    assert!(cert_a.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(cert_a.key_pem.contains("BEGIN PRIVATE KEY"));
    assert_eq!(cert_a.ca_cert_pem, root_pem_1);
    assert_eq!(
        cert_a.spiffe_uri,
        format!("spiffe://picket.local/agent/{agent_id_a}")
    );
    assert_eq!(
        pem_cert_sha256_hex(&cert_a.cert_pem).expect("recompute cert fingerprint"),
        cert_a.fingerprint_sha256
    );

    let agent_id_b = new_id_v7();
    let cert_b = ca2
        .issue_agent_cert(agent_id_b, "idc-gpu-subnet-02", 7)
        .await
        .expect("issue agent cert B");
    assert_ne!(cert_a.fingerprint_sha256, cert_b.fingerprint_sha256);
    assert_ne!(cert_a.key_pem, cert_b.key_pem);
}
