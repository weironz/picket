use std::sync::Arc;
use std::time::Duration;

use picket_audit::{AsyncCommandWriter, CommandRiskMatcher, RecordingStore};
use picket_ca::{SshCaService, X509CaService};
use picket_core::{AppError, ControlEventBus, MasterKey, NodeRole, PicketConfig};
use picket_db::{
    PgControlEventBus, PgPool, PgTicketStore, PicketRepo, connect_pool, ensure_upcoming_partitions,
    run_migrations,
};
use picket_gateway_db::DbGatewayDeps;
use picket_gateway_k8s::K8sProxyService;
use picket_gateway_ssh::{ActiveSessionRegistry, SshGatewayDeps, UpstreamConnector};
use picket_iam::{IamService, OidcClient, PasskeyService, ensure_bootstrap_admin};
use picket_jit::{JitService, WebhookNotifier};
use picket_mcp::McpGatewayService;
use picket_policy::PolicyEvaluator;
use picket_tunnel::AgentTunnelRegistry;
use picket_vault::VaultService;
use tracing::{info, warn};

/// Shared runtime dependencies injected into Axum HTTP/WebSocket handlers and the multi-protocol gateways.
#[derive(Clone)]
pub struct AppState {
    pub role: NodeRole,
    pub node_id: String,
    pub public_url: String,
    pub cookie_secure: bool,
    pub pool: PgPool,
    pub repo: PicketRepo,
    pub ticket_store: PgTicketStore,
    pub event_bus: Arc<PgControlEventBus>,
    pub vault: VaultService,
    pub ssh_ca: SshCaService,
    pub x509_ca: X509CaService,
    pub iam: IamService,
    pub passkeys: PasskeyService,
    pub oidc: Option<OidcClient>,
    pub oidc_providers: Arc<dashmap::DashMap<uuid::Uuid, OidcClient>>,
    pub policy_evaluator: PolicyEvaluator,
    pub risk_matcher: CommandRiskMatcher,
    pub command_writer: AsyncCommandWriter,
    pub recording_store: RecordingStore,
    pub registry: ActiveSessionRegistry,
    pub tunnel_registry: AgentTunnelRegistry,
    pub jit: JitService,
    pub mcp: McpGatewayService,
    pub k8s_proxy: K8sProxyService,
    pub upstream: UpstreamConnector,
}

impl AppState {
    /// Initialize all Picket subsystems (PostgreSQL + migrations + Vault + SSH/X.509 CA + IAM + Passkey + Cedar + Audit + Tunnel + JIT + MCP + K8s/DB/SSH Gateways).
    pub async fn init(config: &PicketConfig) -> Result<Self, AppError> {
        let database_url = config.database_url.as_deref().ok_or_else(|| {
            AppError::Config("DATABASE_URL is required to start picket-server".into())
        })?;
        let master_key_ref = config.master_key.as_ref().ok_or_else(|| {
            AppError::Config("PICKET_MASTER_KEY is required (64-hex 32-byte key)".into())
        })?;
        let master_key = Arc::new(MasterKey::from_bytes(*master_key_ref.expose_bytes()));

        let pool = connect_pool(database_url).await?;
        run_migrations(&pool).await?;
        ensure_upcoming_partitions(&pool, 3).await?;

        let repo = PicketRepo::new(pool.clone());
        let ticket_store = PgTicketStore::new(pool.clone());
        let event_bus = Arc::new(PgControlEventBus::start(pool.clone(), 64).await?);

        let vault = VaultService::init(pool.clone(), master_key).await?;
        let ssh_ca = SshCaService::init(&pool, &vault).await?;
        let x509_ca = X509CaService::init(&pool, &vault).await?;

        let bootstrap = ensure_bootstrap_admin(
            &pool,
            &config.init_admin_user,
            config.init_admin_password.as_deref(),
        )
        .await?;
        if bootstrap.created {
            info!(username = %bootstrap.username, "initialized bootstrap super-admin account");
        }

        let iam = IamService::new(
            repo.clone(),
            vault.clone(),
            config.session_idle_timeout_secs,
        );
        let passkeys = PasskeyService::new(pool.clone(), repo.clone(), &config.public_url);
        let oidc = match &config.oidc {
            Some(cfg) => Some(OidcClient::new(cfg.clone())?),
            None => None,
        };
        let oidc_providers = Arc::new(dashmap::DashMap::new());

        let event_bus_trait: Arc<dyn ControlEventBus> = event_bus.clone();
        let policy_evaluator = PolicyEvaluator::new(repo.clone(), event_bus_trait.clone())?;
        let risk_matcher = CommandRiskMatcher::new(repo.clone(), event_bus_trait.clone()).await?;
        let command_writer = AsyncCommandWriter::spawn(repo.clone());
        let recording_store = RecordingStore::init_from_config(&config.storage).await?;
        let registry = ActiveSessionRegistry::new(event_bus_trait.clone());
        let tunnel_registry = AgentTunnelRegistry::new();
        let webhook_notifier = WebhookNotifier::new(pool.clone(), vault.clone())?;
        let jit = JitService::new(
            pool.clone(),
            repo.clone(),
            event_bus_trait,
            webhook_notifier,
        );
        let upstream = UpstreamConnector::new(repo.clone(), vault.clone(), ssh_ca.clone())
            .with_tunnel_registry(tunnel_registry.clone());
        let mcp = McpGatewayService::new(
            config.node_id.clone(),
            pool.clone(),
            repo.clone(),
            policy_evaluator.clone(),
            risk_matcher.clone(),
            upstream.clone(),
        );
        let k8s_proxy = K8sProxyService::new(
            config.node_id.clone(),
            repo.clone(),
            vault.clone(),
            policy_evaluator.clone(),
            risk_matcher.clone(),
            command_writer.clone(),
        )?;

        // Background worker: periodically purge expired one-time connection tickets, user sessions, and JIT approvals.
        let purge_tickets = ticket_store.clone();
        let purge_pool = pool.clone();
        let purge_jit = jit.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            loop {
                ticker.tick().await;
                if let Err(err) = purge_tickets.purge_expired().await {
                    warn!(error = %err, "failed to purge expired connection tickets");
                }
                let _ = sqlx::query("DELETE FROM user_sessions WHERE expires_at <= NOW()")
                    .execute(&purge_pool)
                    .await;
                if let Err(err) = purge_jit.expire_overdue_requests().await {
                    warn!(error = %err, "failed to expire overdue JIT access requests");
                }
            }
        });

        let cookie_secure = config.public_url.starts_with("https://");

        let state = Self {
            role: config.role,
            node_id: config.node_id.clone(),
            public_url: config.public_url.clone(),
            cookie_secure,
            pool,
            repo,
            ticket_store,
            event_bus,
            vault,
            ssh_ca,
            x509_ca,
            iam,
            passkeys,
            oidc,
            oidc_providers,
            policy_evaluator,
            risk_matcher,
            command_writer,
            recording_store,
            registry,
            tunnel_registry,
            jit,
            mcp,
            k8s_proxy,
            upstream,
        };

        // Background worker: run due remote credential rotation schedules every 60s.
        let rot_state = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(err) = crate::rotation::run_due_rotation_schedules(&rot_state).await {
                    warn!(error = %err, "scheduled credential rotation sweep failed");
                }
            }
        });

        Ok(state)
    }

    #[must_use]
    pub fn ssh_gateway_deps(&self) -> SshGatewayDeps {
        SshGatewayDeps {
            node_id: self.node_id.clone(),
            repo: self.repo.clone(),
            iam: self.iam.clone(),
            policy: self.policy_evaluator.clone(),
            ssh_ca: self.ssh_ca.clone(),
            risk_matcher: self.risk_matcher.clone(),
            command_writer: self.command_writer.clone(),
            recording_store: self.recording_store.clone(),
            registry: self.registry.clone(),
            upstream: self.upstream.clone(),
        }
    }

    #[must_use]
    pub fn db_gateway_deps(&self) -> DbGatewayDeps {
        self.db_gateway_deps_with_tls(None)
    }

    #[must_use]
    pub fn db_gateway_deps_with_tls(
        &self,
        tls_config: Option<Arc<rustls::ServerConfig>>,
    ) -> DbGatewayDeps {
        DbGatewayDeps {
            node_id: self.node_id.clone(),
            repo: self.repo.clone(),
            iam: self.iam.clone(),
            vault: self.vault.clone(),
            policy: self.policy_evaluator.clone(),
            risk_matcher: self.risk_matcher.clone(),
            command_writer: self.command_writer.clone(),
            tunnel_registry: self.tunnel_registry.clone(),
            tls_config,
        }
    }

    #[must_use]
    pub fn rdp_gateway_deps(&self) -> picket_gateway_rdp::RdpGatewayDeps {
        picket_gateway_rdp::RdpGatewayDeps {
            node_id: self.node_id.clone(),
            repo: self.repo.clone(),
            vault: self.vault.clone(),
            policy: self.policy_evaluator.clone(),
            tunnel_registry: self.tunnel_registry.clone(),
            recording_store: self.recording_store.clone(),
        }
    }

    #[must_use]
    pub fn vnc_gateway_deps(&self) -> picket_gateway_vnc::VncGatewayDeps {
        picket_gateway_vnc::VncGatewayDeps {
            node_id: self.node_id.clone(),
            repo: self.repo.clone(),
            vault: self.vault.clone(),
            policy: self.policy_evaluator.clone(),
            tunnel_registry: self.tunnel_registry.clone(),
        }
    }
}
