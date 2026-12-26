//! Transparent Zero-Trust Database Wire-Protocol Proxy Gateway (PostgreSQL v3 & MySQL v10).
//!
//! Supports compound username routing (`picket_user#asset_name#db_user`), Vault credential autofill,
//! `picket-agent` reverse-tunnel routing, Cedar + JIT enforcement, deterministic SQL risk blocking,
//! and full SQL audit logging into `sessions` / `session_commands`.

pub mod mysql_proxy;
pub mod pg_proxy;
pub mod redis_proxy;
pub mod sql_guard;

use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use chrono::{Timelike, Utc};
use picket_audit::{AsyncCommandWriter, CommandRiskMatcher};
use picket_core::AppError;
use picket_db::{AssetAccountRow, AssetRow, PicketRepo};
use picket_iam::{AuthenticatedPrincipal, IamService};
use picket_policy::{EvalContext, EvalPrincipal, EvalResource, PolicyEvaluator};
use picket_tunnel::{AgentTunnelRegistry, TunnelStream};
use picket_vault::VaultService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use uuid::Uuid;

pub use mysql_proxy::{
    MysqlQueryResult, execute_mysql_query, scrub_mysql_text_row_packet, serve_mysql_proxy,
};
pub use pg_proxy::{scrub_pg_data_row_packet, serve_postgres_proxy};
pub use redis_proxy::{inspect_redis_command, serve_redis_proxy, serve_redis_proxy_on_listener};
pub use sql_guard::{SqlGuardDecision, SqlRiskGuard, inspect_sql_ast};

/// Shared runtime dependencies for PostgreSQL and MySQL transparent proxy listeners.
#[derive(Clone)]
pub struct DbGatewayDeps {
    pub node_id: String,
    pub repo: PicketRepo,
    pub iam: IamService,
    pub vault: VaultService,
    pub policy: PolicyEvaluator,
    pub risk_matcher: CommandRiskMatcher,
    pub command_writer: AsyncCommandWriter,
    pub tunnel_registry: AgentTunnelRegistry,
    pub tls_config: Option<std::sync::Arc<rustls::ServerConfig>>,
}

/// Parsed compound database login: `<picket_user>#<asset_name>#<db_user>` or `<picket_user>+<asset_name>+<db_user>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompoundDbLogin {
    pub picket_user: String,
    pub asset_name: String,
    pub db_user: String,
}

impl CompoundDbLogin {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let sep = if raw.contains('#') {
            '#'
        } else if raw.contains('+') {
            '+'
        } else {
            return Err(AppError::Unauthorized(
                "database username must use format '<picket_user>#<asset_name>#<db_user>'".into(),
            ));
        };
        let parts: Vec<&str> = raw.split(sep).collect();
        if parts.len() != 3 || parts.iter().any(|p| p.trim().is_empty()) {
            return Err(AppError::Unauthorized(
                "database username must use format '<picket_user>#<asset_name>#<db_user>'".into(),
            ));
        }
        Ok(Self {
            picket_user: parts[0].trim().to_owned(),
            asset_name: parts[1].trim().to_owned(),
            db_user: parts[2].trim().to_owned(),
        })
    }
}

/// Unified upstream transport supporting both direct TCP and `picket-agent` reverse-tunnel streams.
pub enum UpstreamDbStream {
    Direct(TcpStream),
    Tunnel(TunnelStream),
}

impl AsyncRead for UpstreamDbStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tunnel(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamDbStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tunnel(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_flush(cx),
            Self::Tunnel(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tunnel(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Dial an upstream database endpoint via direct TCP or an online `picket-agent` reverse tunnel.
pub async fn dial_upstream_db_target(
    tunnel_registry: &AgentTunnelRegistry,
    asset: &AssetRow,
    session_id: Uuid,
) -> Result<UpstreamDbStream, AppError> {
    let port = u16::try_from(asset.port)
        .map_err(|_| AppError::Config(format!("invalid asset port: {}", asset.port)))?;
    if let Some(agent_id) = asset.agent_id {
        let stream = tunnel_registry
            .open_tcp_stream(agent_id, &asset.host, port, session_id)
            .await?;
        Ok(UpstreamDbStream::Tunnel(stream))
    } else {
        let tcp = TcpStream::connect((asset.host.as_str(), port))
            .await
            .map_err(|e| {
                AppError::Protocol(format!(
                    "failed to connect upstream DB {}:{}: {e}",
                    asset.host, port
                ))
            })?;
        let _ = tcp.set_nodelay(true);
        Ok(UpstreamDbStream::Direct(tcp))
    }
}

pub(crate) async fn dial_upstream_db(
    deps: &DbGatewayDeps,
    asset: &AssetRow,
    session_id: Uuid,
) -> Result<UpstreamDbStream, AppError> {
    dial_upstream_db_target(&deps.tunnel_registry, asset, session_id).await
}

pub(crate) async fn authorize_db_session(
    deps: &DbGatewayDeps,
    principal: &AuthenticatedPrincipal,
    asset: &AssetRow,
    account: &AssetAccountRow,
    client_ip: &str,
) -> Result<(), AppError> {
    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();
    let has_approved_ticket = deps
        .repo
        .has_active_jit_ticket(principal.id, asset.id, &account.os_username, "db:connect")
        .await?;
    let decision = deps
        .policy
        .authorize(
            &EvalPrincipal {
                id: principal.id,
                username: principal.username.clone(),
                principal_type: principal.principal_type.as_str().to_owned(),
                role: principal.role.as_str().to_owned(),
                groups: principal.groups.clone(),
            },
            "db:connect",
            &EvalResource {
                asset_id: asset.id,
                asset_name: asset.name.clone(),
                env: asset.env.clone(),
                protocol: asset.protocol.clone(),
                os_account: account.os_username.clone(),
                tags,
            },
            &EvalContext {
                client_ip: client_ip.to_owned(),
                mfa_verified: principal.mfa_verified,
                local_hour: i64::from(Utc::now().hour()),
                has_approved_ticket,
            },
        )
        .await?;
    if !decision.is_allowed() {
        return Err(AppError::Forbidden(format!(
            "Cedar policy denied db:connect on '{}@{}'",
            account.os_username, asset.name
        )));
    }
    Ok(())
}

pub(crate) async fn open_vault_db_password(
    deps: &DbGatewayDeps,
    asset: &AssetRow,
    account: &AssetAccountRow,
) -> Result<String, AppError> {
    let (Some(dek_id), Some(ct), Some(nonce)) = (
        account.dek_id,
        account.ciphertext.as_deref(),
        account.nonce.as_deref(),
    ) else {
        return Err(AppError::Config(format!(
            "database account '{}@{}' has no Vault-sealed password",
            account.os_username, asset.name
        )));
    };
    let secret = deps
        .vault
        .open_account_secret(account.id, dek_id, ct, nonce)
        .await?;
    Ok(secret.expose_str().to_owned())
}
