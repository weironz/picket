use std::path::PathBuf;

use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, LoginRequest, SecretType,
};
use picket_cli::{PicketCli, PicketCommand, execute};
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
async fn picket_cli_login_whoami_ls_request_agents_and_ssh_print_e2e() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live CLI E2E test: .env not present");
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-cli-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");
    let cli_cfg_path = rec_dir.join("session.json");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "cli-e2e-node".into(),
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
    let username = format!("cli_ops_{suffix}");
    let pass = "CliOps#2026";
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
    .expect("insert cli user");

    let app = build_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // Seed an asset via REST API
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

    let asset_name = format!("cli-gpu-node-{suffix}");
    let asset: AssetDto = http
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
            protocol: AssetProtocol::Ssh,
            host: "10.1.30.88".into(),
            port: 22,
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
        .expect("create asset")
        .error_for_status()
        .expect("create asset 200")
        .json()
        .await
        .expect("parse asset");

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

    // 1. `picket login`
    let login_out = execute(PicketCli {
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
    assert!(login_out.contains(&username));
    assert!(cli_cfg_path.exists());

    // 2. `picket whoami`
    let whoami_out = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Whoami,
    })
    .await
    .expect("picket whoami");
    assert!(whoami_out.contains(&username));

    // 3. `picket ls --env prod --filter cli-gpu-node`
    let ls_out = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Ls {
            env: Some("prod".into()),
            filter: Some(asset_name.clone()),
        },
    })
    .await
    .expect("picket ls");
    assert!(ls_out.contains(&asset_name));
    assert!(ls_out.contains("10.1.30.88:22"));

    // 4. `picket request`
    let req_out = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Request {
            asset: asset_name.clone(),
            account: "ops".into(),
            action: "ssh:connect".into(),
            duration: 30,
            reason: "CLI emergency GPU check".into(),
            wait: false,
        },
    })
    .await
    .expect("picket request");
    assert!(req_out.contains("JIT request submitted"));
    assert!(req_out.contains("status=pending"));

    // 5. `picket agents`
    let agents_out = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Agents,
    })
    .await
    .expect("picket agents");
    assert!(agents_out.contains("ALLOWED CIDRS"));

    // 6. `picket ssh --print-only`
    let ssh_cmd = execute(PicketCli {
        config: Some(cli_cfg_path.clone()),
        command: PicketCommand::Ssh {
            asset: asset_name.clone(),
            account: "ops".into(),
            gateway_port: 2222,
            print_only: true,
        },
    })
    .await
    .expect("picket ssh print-only");
    assert!(
        ssh_cmd.contains("-i ")
            && ssh_cmd.contains(&format!("-p 2222 {username}+{asset_name}+ops@127.0.0.1")),
        "unexpected ssh_cmd: {ssh_cmd}"
    );

    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
