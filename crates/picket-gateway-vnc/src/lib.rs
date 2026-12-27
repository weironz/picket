//! Zero-Trust VNC (RFB 3.3/3.8) Gateway (`picket-gateway-vnc`).
//!
//! Enforces Cedar `vnc:connect`, resolves Vault-encrypted VNC passwords server-side,
//! routes over direct TCP or `picket-agent` reverse tunnels, performs RFC 6143 DES VNC Auth
//! without ever revealing the password to browsers, and records session lifecycle audit events.

pub mod rfb;

use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use chrono::{Timelike, Utc};
use picket_core::{AppError, new_id_v7};
use picket_db::{AssetAccountRow, AssetRow, NewAuditEvent, PicketRepo, SessionRow};
use picket_policy::{EvalContext, EvalPrincipal, EvalResource, PolicyEvaluator};
use picket_tunnel::AgentTunnelRegistry;
use picket_vault::VaultService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tracing::info;
use uuid::Uuid;

pub use rfb::{
    RfbHandshakeInfo, RfbServerInit, RfbVersion, decode_raw_to_rgba, encrypt_vnc_challenge,
    exchange_init, perform_browser_side_none_handshake, perform_client_handshake,
};

/// Shared runtime dependencies for the VNC gateway.
#[derive(Clone)]
pub struct VncGatewayDeps {
    pub node_id: String,
    pub repo: PicketRepo,
    pub vault: VaultService,
    pub policy: PolicyEvaluator,
    pub tunnel_registry: AgentTunnelRegistry,
}

/// Authorized VNC upstream stream ready for browser RFB relay.
pub struct AuthorizedVncSession {
    pub session_id: Uuid,
    pub asset: AssetRow,
    pub account: AssetAccountRow,
    pub handshake: RfbHandshakeInfo,
    pub server_init: RfbServerInit,
    pub stream: VncStream,
}

/// Unified async stream abstracting direct TCP vs. `picket-agent` reverse tunnel streams.
pub enum VncStream {
    Tcp(TcpStream),
    Tunnel(picket_tunnel::TunnelStream),
}

impl AsyncRead for VncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tunnel(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for VncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tunnel(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tunnel(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tunnel(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Authenticate user access via Cedar `vnc:connect`, open direct/tunneled RFB stream,
/// inject Vault password via RFC 6143 DES challenge-response, and register an audited `sessions` row.
#[allow(clippy::too_many_arguments)]
pub async fn open_authorized_vnc_session(
    deps: &VncGatewayDeps,
    user_id: Uuid,
    username: &str,
    principal_type: &str,
    user_role: &str,
    mfa_verified: bool,
    client_ip: &str,
    asset_id: Uuid,
    account_id: Uuid,
) -> Result<AuthorizedVncSession, AppError> {
    let asset = deps
        .repo
        .find_asset_by_id(asset_id)
        .await?
        .filter(|a| a.protocol == "vnc")
        .ok_or_else(|| AppError::NotFound("VNC asset not found".into()))?;
    let account = deps
        .repo
        .find_asset_account_by_id(account_id)
        .await?
        .filter(|a| a.asset_id == asset.id)
        .ok_or_else(|| AppError::NotFound("VNC asset account not found".into()))?;

    let groups = deps.repo.list_user_groups_for_user(user_id).await?;
    let has_approved_ticket = deps
        .repo
        .has_active_jit_ticket(user_id, asset.id, &account.os_username, "vnc:connect")
        .await
        .unwrap_or(false);
    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();

    let eval = deps
        .policy
        .authorize(
            &EvalPrincipal {
                id: user_id,
                username: username.to_string(),
                principal_type: principal_type.to_string(),
                role: user_role.to_string(),
                groups,
            },
            "vnc:connect",
            &EvalResource {
                asset_id: asset.id,
                asset_name: asset.name.clone(),
                env: asset.env.clone(),
                protocol: "vnc".to_string(),
                os_account: account.os_username.clone(),
                tags,
            },
            &EvalContext {
                client_ip: client_ip.to_string(),
                mfa_verified,
                local_hour: i64::from(Utc::now().hour()),
                has_approved_ticket,
            },
        )
        .await?;

    if !eval.is_allowed() {
        let _ = deps
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(user_id),
                event_type: "vnc.connect",
                target_type: "asset",
                target_id: Some(&asset.name),
                client_ip: Some(client_ip),
                decision: "deny",
                detail: serde_json::json!({
                    "account": account.os_username,
                }),
            })
            .await;
        return Err(AppError::Forbidden(format!(
            "Cedar policy denied vnc:connect on asset '{}'",
            asset.name
        )));
    }

    let password = if let (Some(ct), Some(nonce), Some(dek_id)) =
        (&account.ciphertext, &account.nonce, account.dek_id)
    {
        let plain = deps
            .vault
            .open_account_secret(account.id, dek_id, ct, nonce)
            .await?;
        Some(plain.expose_str().to_string())
    } else {
        None
    };

    let session_id = new_id_v7();
    let target_port = u16::try_from(asset.port).unwrap_or(5900);
    let mut stream = if let Some(agent_id) = asset.agent_id {
        let ts = deps
            .tunnel_registry
            .open_tcp_stream(agent_id, &asset.host, target_port, session_id)
            .await
            .map_err(|e| AppError::Protocol(format!("failed to open VNC reverse tunnel: {e}")))?;
        VncStream::Tunnel(ts)
    } else {
        let target = format!("{}:{target_port}", asset.host);
        let tcp = TcpStream::connect(&target)
            .await
            .map_err(|e| AppError::Protocol(format!("failed to connect to VNC {target}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        VncStream::Tcp(tcp)
    };

    let handshake = perform_client_handshake(&mut stream, password.as_deref()).await?;
    let server_init = exchange_init(&mut stream, true).await?;

    deps.repo
        .create_session(&SessionRow {
            id: session_id,
            user_id,
            principal_type: principal_type.to_string(),
            sponsor_user_id: None,
            asset_id: asset.id,
            asset_account_id: Some(account.id),
            os_username: account.os_username.clone(),
            protocol: "vnc".to_string(),
            client_source: "web_vnc".to_string(),
            client_ip: client_ip.to_string(),
            gateway_node_id: deps.node_id.clone(),
            status: "active".to_string(),
            ai_risk_summary: None,
            started_at: Utc::now(),
            ended_at: None,
            close_reason: None,
        })
        .await?;

    let _ = deps
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(user_id),
            event_type: "vnc.connect",
            target_type: "session",
            target_id: Some(&session_id.to_string()),
            client_ip: Some(client_ip),
            decision: "allow",
            detail: serde_json::json!({
                "asset": asset.name,
                "account": account.os_username,
                "rfb_security_type": handshake.security_type,
                "desktop": server_init.name,
                "width": server_init.width,
                "height": server_init.height,
            }),
        })
        .await;

    info!(
        session_id = %session_id,
        asset = %asset.name,
        desktop = %server_init.name,
        width = server_init.width,
        height = server_init.height,
        "established Zero-Trust VNC session"
    );

    Ok(AuthorizedVncSession {
        session_id,
        asset,
        account,
        handshake,
        server_init,
        stream,
    })
}

/// Mark a VNC session closed in PostgreSQL and record an audit event.
pub async fn close_vnc_session(repo: &PicketRepo, session_id: Uuid, reason: &str) {
    let _ = repo.close_session(session_id, "closed", reason).await;
    let _ = repo
        .insert_audit_event(NewAuditEvent {
            actor_id: None,
            event_type: "vnc.close",
            target_type: "session",
            target_id: Some(&session_id.to_string()),
            client_ip: None,
            decision: "allow",
            detail: serde_json::json!({ "reason": reason }),
        })
        .await;
}
