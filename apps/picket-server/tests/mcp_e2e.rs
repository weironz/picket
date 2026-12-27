use std::path::PathBuf;

use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, CreateMcpTokenRequest, CreateMcpTokenResponse, DecideAccessRequestPayload,
    DraftPolicyRequest, DraftPolicyResponse, LoginRequest, McpApprovalDto, McpApprovalStatus,
    SecretType, UpsertPolicyRequest,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig, new_id_v7};
use picket_server::{AppState, build_router};
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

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
async fn mcp_gateway_readonly_risk_block_write_human_approval_and_nl_to_cedar() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live MCP E2E test: .env not present");
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_http = format!("http://127.0.0.1:{}", addr.port());
    let rec_dir = PathBuf::from(format!("/tmp/picket-mcp-e2e-{}", new_id_v7()));
    std::fs::create_dir_all(&rec_dir).expect("mkdir");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: "mcp-e2e-node".into(),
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
    let sponsor_user = format!("mcp_sponsor_{suffix}");
    let sponsor_pass = "McpSponsor#2026";
    let sponsor_id = new_id_v7();
    let pw_hash = picket_iam::hash_password(sponsor_pass).expect("hash");

    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(sponsor_id)
    .bind(&sponsor_user)
    .bind(format!("{sponsor_user}@picket.test"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("insert sponsor admin");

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
    admin_client
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: sponsor_user.clone(),
            password: sponsor_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login")
        .error_for_status()
        .expect("login 200");

    // 1. Test NL-to-Cedar drafting endpoint
    let draft: DraftPolicyResponse = admin_client
        .post(format!("{base_http}/api/v1/policies/draft"))
        .json(&DraftPolicyRequest {
            prompt: "允许 AI Agent 在开发环境执行 MCP 只读巡检与写操作".into(),
        })
        .send()
        .await
        .expect("draft policy")
        .error_for_status()
        .expect("draft 200")
        .json()
        .await
        .expect("parse draft");
    assert!(draft.schema_valid, "err={:?}", draft.validation_error);
    assert!(draft.cedar_text.contains("mcp:read"));
    assert!(draft.cedar_text.contains("mcp:write"));

    // 2. Create target asset (Vault password auth -> target-ssh:2223)
    let asset_name = format!("mcp-target-{suffix}");
    let asset: AssetDto = admin_client
        .post(format!("{base_http}/api/v1/assets"))
        .json(&CreateAssetRequest {
            name: asset_name.clone(),
            protocol: AssetProtocol::Ssh,
            host: "127.0.0.1".into(),
            port: 2223,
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
        .expect("create asset")
        .error_for_status()
        .expect("create asset 200")
        .json()
        .await
        .expect("parse asset");

    admin_client
        .post(format!("{base_http}/api/v1/assets/{}/accounts", asset.id))
        .json(&CreateAssetAccountRequest {
            os_username: "ops".into(),
            secret_type: SecretType::Password,
            secret_plaintext: Some("picket_target_pass".into()),
        })
        .send()
        .await
        .expect("create account")
        .error_for_status()
        .expect("create account 200");

    // 3. Issue sponsor-bound MCP Token for a fresh `ai_agent` user
    let ai_username = format!("sre-claude-{suffix}");
    let issued: CreateMcpTokenResponse = admin_client
        .post(format!("{base_http}/api/v1/mcp/tokens"))
        .json(&CreateMcpTokenRequest {
            name: format!("claude-ops-{suffix}"),
            agent_username: ai_username.clone(),
            allowed_tools: vec![
                "list_authorized_assets".into(),
                "ssh_exec_readonly".into(),
                "ssh_exec_write".into(),
            ],
            ttl_days: 7,
        })
        .send()
        .await
        .expect("issue mcp token")
        .error_for_status()
        .expect("issue mcp token 200")
        .json()
        .await
        .expect("parse mcp token");
    assert!(issued.raw_token.starts_with("pkt_mcp_"));
    assert_eq!(issued.token_info.sponsor_username, sponsor_user);

    // 4. Add Cedar policy granting this AI agent `mcp:read` + `mcp:write` on `asset_name`
    admin_client
        .post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("mcp-allow-{suffix}"),
            description: "Allow test AI agent MCP access".into(),
            cedar_text: format!(
                r#"permit(
    principal,
    action in [Picket::Action::"mcp:read", Picket::Action::"mcp:write"],
    resource
) when {{
    principal.username == "{ai_username}" &&
    principal.principal_type == "ai_agent" &&
    resource.name == "{asset_name}"
}};"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create mcp policy")
        .error_for_status()
        .expect("create mcp policy 200");

    // 5. Invoke MCP JSON-RPC `initialize` + `tools/list` + `list_authorized_assets`
    let mcp_client = reqwest::Client::new();
    let call_mcp = |payload: serde_json::Value| {
        let c = mcp_client.clone();
        let url = format!("{base_http}/api/v1/mcp");
        let tok = issued.raw_token.clone();
        async move {
            c.post(&url)
                .bearer_auth(&tok)
                .json(&payload)
                .send()
                .await
                .expect("mcp post")
                .error_for_status()
                .expect("mcp 200")
                .json::<serde_json::Value>()
                .await
                .expect("parse mcp json")
        }
    };

    let init_resp = call_mcp(json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}
    }))
    .await;
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "picket-pam-mcp");
    assert_eq!(
        init_resp["result"]["picketAttribution"]["sponsor"],
        sponsor_user
    );

    let list_tools = call_mcp(json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
    }))
    .await;
    assert_eq!(
        list_tools["result"]["tools"]
            .as_array()
            .expect("tools")
            .len(),
        3
    );

    let assets_resp = call_mcp(json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "list_authorized_assets", "arguments": {} }
    }))
    .await;
    assert_eq!(assets_resp["result"]["isError"], false);
    assert!(
        assets_resp["result"]["structuredContent"]
            .as_array()
            .expect("assets array")
            .iter()
            .any(|a| a["name"] == asset_name)
    );

    // 6. Execute safe read-only command `uname -s` -> succeeds and records sponsor-attributed session!
    let ro_resp = call_mcp(json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {
            "name": "ssh_exec_readonly",
            "arguments": {
                "asset_name": asset_name,
                "os_username": "ops",
                "command": "uname -s"
            }
        }
    }))
    .await;
    assert_eq!(ro_resp["result"]["isError"], false);
    assert_eq!(
        ro_resp["result"]["structuredContent"]["stdout"]
            .as_str()
            .expect("stdout")
            .trim(),
        "Linux"
    );
    let ro_session_id = Uuid::parse_str(
        ro_resp["result"]["structuredContent"]["session_id"]
            .as_str()
            .expect("session_id"),
    )
    .expect("uuid");

    // Verify PostgreSQL session row attributes both `ai_agent` and human `sponsor_user_id`!
    let (client_source, stored_sponsor): (String, Option<Uuid>) =
        sqlx::query_as("SELECT client_source, sponsor_user_id FROM sessions WHERE id = $1")
            .bind(ro_session_id)
            .fetch_one(&state.pool)
            .await
            .expect("fetch mcp session");
    assert_eq!(client_source, "mcp_agent");
    assert_eq!(stored_sponsor, Some(sponsor_id));

    // 7. Destructive command `rm -rf /` on `ssh_exec_readonly` MUST be deterministically blocked!
    let blocked_resp = call_mcp(json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {
            "name": "ssh_exec_readonly",
            "arguments": {
                "asset_name": asset_name,
                "os_username": "ops",
                "command": "rm -rf /"
            }
        }
    }))
    .await;
    assert_eq!(blocked_resp["result"]["isError"], true);

    // 8. Human-in-the-Loop write approval flow:
    // 8a. First call queues approval and does NOT execute!
    let write_cmd = format!("touch /tmp/picket_mcp_{suffix} && echo written_ok");
    let pending_resp = call_mcp(json!({
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {
            "name": "ssh_exec_write",
            "arguments": {
                "asset_name": asset_name,
                "os_username": "ops",
                "command": write_cmd,
                "rationale": "Create diagnostic marker file"
            }
        }
    }))
    .await;
    assert_eq!(pending_resp["result"]["isError"], false);
    assert_eq!(
        pending_resp["result"]["structuredContent"]["status"],
        "pending_approval"
    );
    let approval_id = Uuid::parse_str(
        pending_resp["result"]["structuredContent"]["approval_id"]
            .as_str()
            .expect("approval_id"),
    )
    .expect("approval uuid");

    // 8b. Human sponsor approves in Picket Console API
    let approved_dto: McpApprovalDto = admin_client
        .post(format!(
            "{base_http}/api/v1/mcp/approvals/{approval_id}/approve"
        ))
        .json(&DecideAccessRequestPayload {
            note: "Approved marker creation".into(),
        })
        .send()
        .await
        .expect("approve mcp write")
        .error_for_status()
        .expect("approve 200")
        .json()
        .await
        .expect("parse approval dto");
    assert_eq!(approved_dto.status, McpApprovalStatus::Approved);

    // 8c. Re-invoke `ssh_exec_write` with `approval_id` -> executes cleanly!
    let exec_write_resp = call_mcp(json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {
            "name": "ssh_exec_write",
            "arguments": {
                "asset_name": asset_name,
                "os_username": "ops",
                "command": write_cmd,
                "rationale": "Create diagnostic marker file",
                "approval_id": approval_id.to_string()
            }
        }
    }))
    .await;
    assert_eq!(exec_write_resp["result"]["isError"], false);
    assert_eq!(
        exec_write_resp["result"]["structuredContent"]["status"],
        "executed"
    );
    assert_eq!(
        exec_write_resp["result"]["structuredContent"]["stdout"]
            .as_str()
            .expect("stdout")
            .trim(),
        "written_ok"
    );

    // 8d. Replaying the same `approval_id` MUST fail (single-use atomic claim!)
    let replay_write = call_mcp(json!({
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {
            "name": "ssh_exec_write",
            "arguments": {
                "asset_name": asset_name,
                "os_username": "ops",
                "command": write_cmd,
                "approval_id": approval_id.to_string()
            }
        }
    }))
    .await;
    assert_eq!(replay_write["result"]["isError"], true);

    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
