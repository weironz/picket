pub mod agents;
pub mod assets;
pub mod audit;
pub mod auth;
pub mod bots;
pub mod command_rules;
pub mod db_query;
pub mod enterprise;
pub mod governance;
pub mod jit;
pub mod k8s;
pub mod ldap;
pub mod mcp;
pub mod policies;
pub mod pqc;
pub mod rdp;
pub mod secret_providers;
pub mod sftp;
pub mod tickets;
pub mod users;
pub mod vnc;
pub mod web_apps;

use axum::Router;
use axum::routing::{any, delete, get, post, put};

use crate::state::AppState;
use crate::ws;

/// Mount all `/api/v1/*` Control Plane, SFTP, Audit, Agent Tunnel, JIT, MCP, and WebSocket routes.
pub fn router() -> Router<AppState> {
    Router::new()
        // Auth, MFA, OIDC & System CA
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/totp/setup", post(auth::totp_setup))
        .route("/auth/totp/verify", post(auth::totp_verify))
        .route(
            "/auth/passkey/register/start",
            post(auth::passkey_register_start),
        )
        .route(
            "/auth/passkey/register/finish",
            post(auth::passkey_register_finish),
        )
        .route("/auth/passkey/login/start", post(auth::passkey_login_start))
        .route(
            "/auth/passkey/login/finish",
            post(auth::passkey_login_finish),
        )
        .route("/auth/passkeys", get(auth::list_passkeys))
        .route("/auth/passkeys/{id}", delete(auth::delete_passkey))
        .route("/auth/oidc/providers", get(auth::list_public_sso_providers))
        .route("/auth/oidc/login", get(auth::oidc_login))
        .route("/auth/oidc/callback", get(auth::oidc_callback))
        .route("/auth/oidc/login/{id}", get(auth::oidc_provider_login))
        .route(
            "/auth/oidc/callback/{id}",
            get(auth::oidc_provider_callback),
        )
        .route("/auth/ssh-cert", post(auth::issue_client_ssh_cert))
        .route("/ca/ssh-user", get(auth::get_ssh_user_ca))
        .route("/ca/root-cert", get(auth::get_root_ca_cert))
        // Users & Groups
        .route("/users", get(users::list_users).post(users::create_user))
        .route("/users/{id}", delete(users::delete_user))
        .route("/groups", get(users::list_groups).post(users::create_group))
        .route("/groups/{id}/members", put(users::update_group_members))
        // Reverse-Tunnel Agents & Enrollment
        .route("/agents", get(agents::list_agents))
        .route("/agents/tokens", post(agents::create_enrollment_token))
        .route("/agents/enroll", post(agents::enroll_agent))
        .route("/agents/{id}", delete(agents::revoke_agent))
        .route("/agent/tunnel", get(agents::agent_tunnel_ws))
        // Machine ID (`tbot`) Short-Lived Workload Credential Renewal
        .route("/bots", get(bots::list_bots).post(bots::create_bot))
        .route("/bots/{id}", delete(bots::delete_bot))
        .route("/bots/renew", post(bots::renew_bot_credentials))
        // JIT Temporary Access Approvals & Notification Webhooks
        .route(
            "/jit/requests",
            get(jit::list_requests).post(jit::create_request),
        )
        .route("/jit/requests/{id}/approve", post(jit::approve_request))
        .route("/jit/requests/{id}/deny", post(jit::deny_request))
        .route("/jit/requests/{id}/revoke", post(jit::revoke_request))
        .route(
            "/webhooks",
            get(jit::list_webhooks).post(jit::create_webhook),
        )
        .route("/webhooks/{id}", delete(jit::delete_webhook))
        // Live High-Risk Command Suspend-and-Approve & Scheduled Remote Credential Rotation
        .route(
            "/command-approvals",
            get(enterprise::list_command_approvals),
        )
        .route(
            "/command-approvals/{id}/approve",
            post(enterprise::approve_command),
        )
        .route(
            "/command-approvals/{id}/deny",
            post(enterprise::deny_command),
        )
        .route(
            "/rotation-schedules",
            get(enterprise::list_rotation_schedules).post(enterprise::upsert_rotation_schedule),
        )
        .route(
            "/rotation-schedules/{id}",
            delete(enterprise::delete_rotation_schedule),
        )
        // Zero-Trust Internal Web Applications (Teleport App Access parity)
        .route(
            "/web-apps",
            get(web_apps::list_web_apps).post(web_apps::create_web_app),
        )
        .route("/web-apps/{id}", delete(web_apps::delete_web_app))
        // PAM for AI: Controlled MCP Gateway & Human-in-the-Loop Write Approvals
        .route("/mcp", post(mcp::mcp_rpc))
        .route("/mcp/tokens", get(mcp::list_tokens).post(mcp::create_token))
        .route("/mcp/tokens/{id}", delete(mcp::revoke_token))
        .route("/mcp/approvals", get(mcp::list_approvals))
        .route("/mcp/approvals/{id}/approve", post(mcp::approve_write))
        .route("/mcp/approvals/{id}/deny", post(mcp::deny_write))
        // Assets, Asset Groups, Bulk Import/Export, Vault Rotation & SSO
        .route(
            "/assets",
            get(assets::list_assets).post(assets::create_asset),
        )
        .route("/assets/import", post(governance::bulk_import_assets))
        .route("/assets/export", get(governance::export_assets))
        .route("/assets/{id}", delete(assets::delete_asset))
        .route("/assets/{id}/accounts", post(assets::create_asset_account))
        .route(
            "/assets/{id}/accounts/{account_id}",
            delete(assets::delete_asset_account),
        )
        .route(
            "/assets/{id}/accounts/{account_id}/rotate",
            post(governance::rotate_account_secret),
        )
        .route(
            "/asset-groups",
            get(governance::list_asset_groups).post(governance::create_asset_group),
        )
        .route("/asset-groups/{id}", delete(governance::delete_asset_group))
        .route(
            "/asset-groups/{id}/members",
            put(governance::update_asset_group_members),
        )
        .route(
            "/sso/providers",
            get(governance::list_sso_providers).post(governance::create_sso_provider),
        )
        .route(
            "/sso/providers/{id}",
            delete(governance::delete_sso_provider),
        )
        .route(
            "/sso/providers/{id}/sync",
            post(governance::sync_sso_directory),
        )
        // Native LDAP / Active Directory Authentication & Directory Sync
        .route(
            "/ldap/providers",
            get(ldap::list_providers).post(ldap::create_provider),
        )
        .route("/ldap/providers/{id}", delete(ldap::delete_provider))
        .route("/ldap/providers/{id}/test", post(ldap::test_provider))
        .route("/ldap/providers/{id}/sync", post(ldap::sync_provider))
        // External Secret Managers (Infisical / HashiCorp Vault / OpenBao)
        .route(
            "/secret-providers",
            get(secret_providers::list_providers).post(secret_providers::create_provider),
        )
        .route(
            "/secret-providers/{id}",
            delete(secret_providers::delete_provider),
        )
        .route(
            "/secret-providers/{id}/test",
            post(secret_providers::test_provider),
        )
        .route(
            "/secret-providers/{id}/fetch",
            post(secret_providers::fetch_secret_preview),
        )
        // Global Post-Quantum Cryptography (PQC) Policy
        .route(
            "/settings/pqc",
            get(pqc::get_pqc_policy).put(pqc::update_pqc_policy),
        )
        // Cedar Policies, Simulator & NL-to-Cedar Drafting
        .route(
            "/policies",
            get(policies::list_policies).post(policies::create_policy),
        )
        .route(
            "/policies/{id}",
            put(policies::update_policy).delete(policies::delete_policy),
        )
        .route("/policies/simulate", post(policies::simulate))
        .route("/policies/draft", post(mcp::draft_policy))
        // Command Risk Rules
        .route(
            "/command-rules",
            get(command_rules::list_command_rules).post(command_rules::create_command_rule),
        )
        .route(
            "/command-rules/{id}",
            delete(command_rules::delete_command_rule),
        )
        // Sessions, One-Time Tickets & Audit
        .route("/sessions/ticket", post(tickets::create_ticket))
        .route("/sessions", get(audit::list_sessions))
        .route("/sessions/{id}", get(audit::get_session))
        .route("/sessions/{id}/terminate", post(audit::terminate_session))
        .route("/audit/commands", get(audit::search_commands))
        .route("/audit/events", get(audit::list_audit_events))
        .route("/audit/k8s", get(k8s::list_k8s_audit_events))
        .route("/audit/sessions/{id}/analyze", post(audit::analyze_session))
        .route(
            "/audit/recordings/{session_id}/stream",
            get(audit::stream_recording),
        )
        .route(
            "/audit/recordings/{session_id}/rdp-frames",
            get(audit::get_rdp_recording_frames),
        )
        // Zero-disk Streaming Web SFTP
        .route("/sftp/{asset_id}/{account_id}/ls", get(sftp::list_dir))
        .route(
            "/sftp/{asset_id}/{account_id}/download",
            get(sftp::download_file),
        )
        .route(
            "/sftp/{asset_id}/{account_id}/upload",
            post(sftp::upload_file),
        )
        .route(
            "/sftp/{asset_id}/{account_id}/rm",
            delete(sftp::remove_path),
        )
        // Zero-Trust Web SQL Query Workbench
        .route(
            "/db/{asset_id}/{account_id}/query",
            post(db_query::execute_web_sql),
        )
        // Zero-Trust Kubernetes API Reverse Proxy, Kubeconfig, Client Cert, Pods & WebSocket Exec
        .route("/k8s/{asset_id}/kubeconfig", get(k8s::get_kubeconfig))
        .route(
            "/k8s/{asset_id}/client-cert",
            post(k8s::issue_k8s_client_cert),
        )
        .route("/k8s/{asset_id}/pods", get(k8s::list_k8s_pods))
        .route("/k8s/{asset_id}", any(k8s::proxy_k8s_root))
        .route("/k8s/{asset_id}/{*path}", any(k8s::proxy_k8s_path))
        // Binary WebSocket Terminal, K8s Pod Exec, RDP Desktop, VNC Desktop & Admin Live Watch
        .route("/ws/ssh", get(ws::ssh_ws::ws_ssh_handler))
        .route("/ws/k8s/{asset_id}/exec", get(k8s::ws_k8s_exec))
        .route("/ws/rdp/{asset_id}/{account_id}", get(rdp::ws_rdp_handler))
        .route("/ws/vnc/{asset_id}/{account_id}", get(vnc::ws_vnc_handler))
        .route(
            "/ws/watch/{session_id}",
            get(ws::live_watch_ws::ws_live_watch_handler),
        )
}
