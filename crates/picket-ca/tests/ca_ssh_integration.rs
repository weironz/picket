use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use picket_ca::{DEFAULT_SSH_CERT_TTL_SECS, EphemeralSshCertParams, InternalX509Ca, SshCaService};
use picket_core::{MasterKey, new_id_v7};
use picket_db::{connect_pool, run_migrations};
use picket_vault::VaultService;
use russh::client::{self, AuthResult};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};

struct AcceptAnyHostKey;

impl client::Handler for AcceptAnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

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
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[tokio::test]
async fn vault_rotation_and_ephemeral_ssh_ca_cert_against_live_target_sshd() {
    // Verify pure-Rust X.509 CA generation
    let x509 = InternalX509Ca::generate("picket-internal-ca").expect("X.509 CA generation");
    assert!(x509.cert_pem.contains("BEGIN CERTIFICATE"));

    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live Vault+SSH CA integration test: .env not present");
        return;
    };

    let pool = connect_pool(&db_url).await.expect("connect dev PG");
    run_migrations(&pool).await.expect("run migrations");
    let master_key = Arc::new(MasterKey::from_hex(&master_hex).expect("parse PICKET_MASTER_KEY"));

    // 1. Verify VaultService seal/open + AAD + DEK rotation
    let vault = VaultService::init(pool.clone(), master_key)
        .await
        .expect("init VaultService");
    let acct_a = new_id_v7();
    let acct_b = new_id_v7();
    let sealed_v1 = vault
        .seal_account_secret(acct_a, "picket_target_pass")
        .await
        .expect("seal v1 secret");

    let rotated_dek = vault.rotate_dek().await.expect("rotate DEK");
    assert_ne!(sealed_v1.dek_id, rotated_dek);

    let opened_v1 = vault
        .open_account_secret(
            acct_a,
            sealed_v1.dek_id,
            &sealed_v1.ciphertext,
            &sealed_v1.nonce,
        )
        .await
        .expect("old DEK secret must remain readable after rotation");
    assert_eq!(opened_v1.expose_str(), "picket_target_pass");

    // Cross-account AAD transplant MUST fail
    assert!(
        vault
            .open_account_secret(
                acct_b,
                sealed_v1.dek_id,
                &sealed_v1.ciphertext,
                &sealed_v1.nonce
            )
            .await
            .is_err()
    );

    // 2. Initialize SSH CA and write public key into target-ssh container's mounted TrustedUserCAKeys file
    let ssh_ca = SshCaService::init(&pool, &vault)
        .await
        .expect("init SshCaService");
    let ca_pubkey = ssh_ca.user_ca_public_key().await;
    let ca_pub_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.dev-data/ca/picket_user_ca.pub");
    std::fs::write(&ca_pub_path, format!("{ca_pubkey}\n"))
        .expect("write TrustedUserCAKeys file for target-ssh");

    // 3. Issue a 5-minute ephemeral SSH certificate for principal "ops" and authenticate WITHOUT any password!
    let cred = ssh_ca
        .issue_ephemeral_ssh_cert(&EphemeralSshCertParams {
            session_id: new_id_v7(),
            actor_username: "alice".to_string(),
            target_os_principal: "ops".to_string(),
            ttl_secs: DEFAULT_SSH_CERT_TTL_SECS,
            permit_pty: true,
            permit_port_forwarding: false,
        })
        .await
        .expect("issue 5-minute SSH cert");

    let cfg = Arc::new(client::Config::default());
    let mut handle = client::connect(cfg.clone(), ("127.0.0.1", 2223), AcceptAnyHostKey)
        .await
        .expect("connect to target-ssh:2223");
    let auth_res = handle
        .authenticate_openssh_cert(
            "ops",
            PrivateKeyWithHashAlg::new(Arc::new(cred.private_key), None),
            cred.certificate,
        )
        .await
        .expect("SSH cert auth RPC");
    assert!(
        matches!(auth_res, AuthResult::Success),
        "valid 5-minute OpenSSH User CA cert must authenticate passwordlessly: {auth_res:?}"
    );
    drop(handle);

    // 4. Issue an ALREADY EXPIRED certificate and verify target sshd rejects it
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let expired = ssh_ca
        .issue_ephemeral_ssh_cert_with_window(
            &EphemeralSshCertParams {
                session_id: new_id_v7(),
                actor_username: "alice".to_string(),
                target_os_principal: "ops".to_string(),
                ttl_secs: 60,
                permit_pty: true,
                permit_port_forwarding: false,
            },
            now.saturating_sub(600),
            now.saturating_sub(60),
        )
        .await
        .expect("issue expired cert for negative test");

    let mut handle2 = client::connect(cfg, ("127.0.0.1", 2223), AcceptAnyHostKey)
        .await
        .expect("connect to target-ssh:2223 for negative test");
    let expired_res = handle2
        .authenticate_openssh_cert(
            "ops",
            PrivateKeyWithHashAlg::new(Arc::new(expired.private_key), None),
            expired.certificate,
        )
        .await
        .expect("expired SSH cert auth RPC");
    assert!(
        !matches!(expired_res, AuthResult::Success),
        "expired OpenSSH certificate MUST be rejected by target sshd"
    );
}
