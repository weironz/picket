use std::collections::BTreeMap;
use std::path::PathBuf;

use picket_api_types::{
    AssetAccountDto, AssetAuthMode, AssetDto, AssetEnv, AssetGroupDto, AssetProtocol,
    BulkImportAssetsRequest, BulkImportAssetsResponse, CreateAssetAccountRequest,
    CreateAssetGroupRequest, CreateAssetRequest, CreateSsoProviderRequest, LoginRequest,
    RotateAccountSecretRequest, RotateAccountSecretResponse, SecretType, SsoProviderDto,
    UpdateAssetGroupMembersRequest, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_policy::{EvalContext, EvalPrincipal, EvalResource};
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
async fn asset_groups_cedar_bulk_import_rotation_and_sso_e2e() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live governance E2E test: .env not present");
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-gov-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "gov-e2e-node".into(),
        http_bind: addr,
        ssh_bind: "127.0.0.1:0".parse().expect("ssh bind"),
        public_url: base.clone(),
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
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let run_hex = new_id_v7().simple().to_string();
    let suffix = &run_hex[run_hex.len() - 8..];
    let admin_user = format!("gov_admin_{suffix}");
    let admin_pass = "GovAdmin#2026";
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
        .post(format!("{base}/api/v1/auth/login"))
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

    // 1. Bulk CSV import 2 assets & verify export
    let csv = format!(
        "name,protocol,host,port,env,auth_mode\n\
         gpu-node-a-{suffix},ssh,10.50.1.10,22,prod,ssh_ca\n\
         gpu-node-b-{suffix},postgres,10.50.1.11,5432,staging,vault\n"
    );
    let import_res: BulkImportAssetsResponse = client
        .post(format!("{base}/api/v1/assets/import"))
        .json(&BulkImportAssetsRequest {
            format: "csv".into(),
            payload: csv,
        })
        .send()
        .await
        .expect("bulk import")
        .error_for_status()
        .expect("import 200")
        .json()
        .await
        .expect("parse import");
    assert_eq!(import_res.imported, 2);
    assert!(import_res.errors.is_empty());

    let exported: Vec<AssetDto> = client
        .get(format!("{base}/api/v1/assets/export"))
        .send()
        .await
        .expect("export")
        .error_for_status()
        .expect("export 200")
        .json()
        .await
        .expect("parse export");
    let asset_a = exported
        .iter()
        .find(|a| a.name == format!("gpu-node-a-{suffix}"))
        .expect("imported asset a");
    let asset_b = exported
        .iter()
        .find(|a| a.name == format!("gpu-node-b-{suffix}"))
        .expect("imported asset b");

    // 2. Create AssetGroup, assign asset_a ONLY, create Cedar policy referencing `resource in Picket::AssetGroup::"..."`
    let group_name = format!("gpu-cluster-{suffix}");
    let group: AssetGroupDto = client
        .post(format!("{base}/api/v1/asset-groups"))
        .json(&CreateAssetGroupRequest {
            name: group_name.clone(),
            description: "Production GPU training cluster".into(),
        })
        .send()
        .await
        .expect("create group")
        .error_for_status()
        .expect("group 200")
        .json()
        .await
        .expect("parse group");

    client
        .put(format!("{base}/api/v1/asset-groups/{}/members", group.id))
        .json(&UpdateAssetGroupMembersRequest {
            asset_ids: vec![asset_a.id],
        })
        .send()
        .await
        .expect("update members")
        .error_for_status()
        .expect("members 200");

    let member_user = format!("gpu_ops_{suffix}");
    client
        .post(format!("{base}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("allow-group-{suffix}"),
            description: "Permit only members of gpu-cluster AssetGroup".into(),
            cedar_text: format!(
                "permit(\n  principal == Picket::User::\"{member_user}\",\n  action == Picket::Action::\"ssh:connect\",\n  resource in Picket::AssetGroup::\"{group_name}\"\n);"
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("policy 200");

    let eval_principal = EvalPrincipal {
        id: new_id_v7(),
        username: member_user,
        principal_type: "human".into(),
        role: "member".into(),
        groups: Vec::new(),
    };
    let eval_ctx = EvalContext {
        client_ip: "127.0.0.1".into(),
        mfa_verified: true,
        local_hour: 10,
        has_approved_ticket: false,
    };

    let dec_a = state
        .policy_evaluator
        .authorize(
            &eval_principal,
            "ssh:connect",
            &EvalResource {
                asset_id: asset_a.id,
                asset_name: asset_a.name.clone(),
                env: "prod".into(),
                protocol: "ssh".into(),
                os_account: "ops".into(),
                tags: BTreeMap::new(),
            },
            &eval_ctx,
        )
        .await
        .expect("eval a");
    assert!(dec_a.is_allowed(), "asset_a in AssetGroup must be allowed");

    let dec_b = state
        .policy_evaluator
        .authorize(
            &eval_principal,
            "ssh:connect",
            &EvalResource {
                asset_id: asset_b.id,
                asset_name: asset_b.name.clone(),
                env: "staging".into(),
                protocol: "postgres".into(),
                os_account: "ops".into(),
                tags: BTreeMap::new(),
            },
            &eval_ctx,
        )
        .await
        .expect("eval b");
    assert!(
        !dec_b.is_allowed(),
        "asset_b NOT in AssetGroup must be denied"
    );

    // 3. Vault Credential Rotation (manual + auto-generated)
    let acc: AssetAccountDto = client
        .post(format!("{base}/api/v1/assets/{}/accounts", asset_b.id))
        .json(&CreateAssetAccountRequest {
            os_username: "dbops".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("InitialPass#1".into()),
        })
        .send()
        .await
        .expect("create account")
        .error_for_status()
        .expect("account 200")
        .json()
        .await
        .expect("parse account");

    let rot: RotateAccountSecretResponse = client
        .post(format!(
            "{base}/api/v1/assets/{}/accounts/{}/rotate",
            asset_b.id, acc.id
        ))
        .json(&RotateAccountSecretRequest {
            new_secret: Some("RotatedPass#2026!".into()),
            apply_to_target: false,
        })
        .send()
        .await
        .expect("rotate")
        .error_for_status()
        .expect("rotate 200")
        .json()
        .await
        .expect("parse rotate");
    assert_eq!(rot.rotation_mode, "manual");

    let updated_row = state
        .repo
        .find_asset_account_by_id(acc.id)
        .await
        .expect("find account")
        .expect("exists");
    let decrypted = state
        .vault
        .open_account_secret(
            updated_row.id,
            updated_row.dek_id.expect("dek"),
            updated_row.ciphertext.as_deref().expect("ct"),
            updated_row.nonce.as_deref().expect("nonce"),
        )
        .await
        .expect("decrypt");
    assert_eq!(decrypted.expose_str(), "RotatedPass#2026!");

    // Auto-generated rotation
    let rot_auto: RotateAccountSecretResponse = client
        .post(format!(
            "{base}/api/v1/assets/{}/accounts/{}/rotate",
            asset_b.id, acc.id
        ))
        .json(&RotateAccountSecretRequest {
            new_secret: None,
            apply_to_target: false,
        })
        .send()
        .await
        .expect("rotate auto")
        .error_for_status()
        .expect("rotate auto 200")
        .json()
        .await
        .expect("parse auto rotate");
    assert_eq!(rot_auto.rotation_mode, "auto_generated");
    assert_eq!(rot_auto.secret_length, 24);

    // 4. Enterprise SSO Provider CRUD (verifying secret is never echoed)
    let sso: SsoProviderDto = client
        .post(format!("{base}/api/v1/sso/providers"))
        .json(&CreateSsoProviderRequest {
            name: format!("feishu-corp-{suffix}"),
            provider_type: "feishu".into(),
            issuer_url: "https://passport.feishu.cn".into(),
            client_id: "cli_picket_demo".into(),
            client_secret: "SuperSecretFeishuAppKey999".into(),
            redirect_url: None,
            default_role: "member".into(),
            auto_provision: true,
        })
        .send()
        .await
        .expect("create sso")
        .error_for_status()
        .expect("sso 200")
        .json()
        .await
        .expect("parse sso");
    assert_eq!(sso.provider_type, "feishu");

    let list_text = client
        .get(format!("{base}/api/v1/sso/providers"))
        .send()
        .await
        .expect("list sso")
        .text()
        .await
        .expect("list text");
    assert!(list_text.contains(&sso.name));
    assert!(!list_text.contains("SuperSecretFeishuAppKey999"));

    client
        .delete(format!("{base}/api/v1/sso/providers/{}", sso.id))
        .send()
        .await
        .expect("delete sso")
        .error_for_status()
        .expect("delete 204");

    // Clean unused import check for CreateAssetRequest (ensure JSON format also compiles)
    let _ = CreateAssetRequest {
        name: "unused".into(),
        protocol: AssetProtocol::Ssh,
        host: "127.0.0.1".into(),
        port: 22,
        auth_mode: AssetAuthMode::SshCa,
        agent_id: None,
        env: AssetEnv::Dev,
        host_key_fingerprint: None,
        custom_ca_pem: None,
        pqc_mode: picket_api_types::PqcMode::default(),
        tags: BTreeMap::new(),
    };

    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
