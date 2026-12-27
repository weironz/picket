use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::{Timelike, Utc};
use picket_audit::{
    AsyncCommandWriter, CommandRiskMatcher, RecordingStore, RiskDisposition, format_block_banner,
};
use picket_ca::SshCaService;
use picket_core::{AppError, new_id_v7};
use picket_db::{AssetAccountRow, AssetRow, NewAuditEvent, PicketRepo, SessionRow};
use picket_iam::{AuthenticatedPrincipal, IamService};
use picket_policy::{EvalContext, EvalPrincipal, EvalResource, PolicyEvaluator};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server, Session};
use russh::{Channel, ChannelId, ChannelMsg, Pty};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::bridge::{
    BridgeClientInput, BridgeClientOutput, BridgeContext, run_interactive_pty_bridge,
};
use crate::registry::{ActiveSessionMeta, ActiveSessionRegistry};
use crate::router::CompoundSshLogin;
use crate::sftp_tap::SftpTapInspector;
use crate::upstream::UpstreamConnector;

/// Shared dependencies injected into the transparent SSH 2.0 proxy server (`2222`).
#[derive(Clone)]
pub struct SshGatewayDeps {
    pub node_id: String,
    pub repo: PicketRepo,
    pub iam: IamService,
    pub policy: PolicyEvaluator,
    pub ssh_ca: SshCaService,
    pub upstream: UpstreamConnector,
    pub risk_matcher: CommandRiskMatcher,
    pub command_writer: AsyncCommandWriter,
    pub recording_store: RecordingStore,
    pub registry: ActiveSessionRegistry,
}

/// Build a `russh::Preferred` KEX algorithm list honoring Picket's Post-Quantum Cryptography policy:
/// - `"default"`: classical ECDH/DH algorithms only (legacy compatibility)
/// - `"preferred"`: hybrid ML-KEM (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) first with classical fallback
/// - `"required"`: hybrid ML-KEM algorithms strictly required (rejects classical-only peers)
#[must_use]
pub fn pqc_preferred_kex(mode: &str) -> russh::Preferred {
    use russh::kex;
    let mut pref = russh::Preferred::default();
    let kex_list: Vec<kex::Name> = match mode.trim().to_ascii_lowercase().as_str() {
        "default" | "off" | "classical" => vec![
            kex::CURVE25519,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::DH_GEX_SHA256,
            kex::DH_G14_SHA256,
        ],
        "required" | "strict" => vec![
            kex::MLKEM768X25519_SHA256,
            kex::MLKEM768NISTP256_SHA256,
            kex::MLKEM1024NISTP384_SHA384,
        ],
        _ => vec![
            kex::MLKEM768X25519_SHA256,
            kex::MLKEM768NISTP256_SHA256,
            kex::MLKEM1024NISTP384_SHA384,
            kex::CURVE25519,
            kex::ECDH_SHA2_NISTP256,
            kex::DH_G14_SHA256,
        ],
    };
    pref.kex = std::borrow::Cow::Owned(kex_list);
    pref
}

/// Return the ordered list of SSH KEX algorithm names active for a given PQC mode.
#[must_use]
pub fn pqc_kex_algorithm_names(mode: &str) -> Vec<String> {
    pqc_preferred_kex(mode)
        .kex
        .iter()
        .map(|n| n.as_ref().to_string())
        .collect()
}

/// Transparent SSH/SFTP server accepting native OpenSSH (`ssh`, `scp`, `sftp`) connections.
#[derive(Clone)]
pub struct SshGatewayServer {
    deps: SshGatewayDeps,
    pqc_mode: String,
}

impl SshGatewayServer {
    #[must_use]
    pub fn new(deps: SshGatewayDeps) -> Self {
        Self {
            deps,
            pqc_mode: "preferred".to_string(),
        }
    }

    #[must_use]
    pub fn with_pqc_mode(mut self, mode: impl Into<String>) -> Self {
        self.pqc_mode = mode.into();
        self
    }

    /// Build a DoS-hardened `russh::server::Config` using Picket's internal SSH Host CA keypair and PQC KEX policy.
    pub async fn build_server_config(&self) -> Arc<server::Config> {
        let host_key = self.deps.ssh_ca.gateway_host_key().await;
        let mut cfg = server::Config::default();
        cfg.inactivity_timeout = Some(Duration::from_secs(1800));
        cfg.auth_rejection_time = Duration::from_secs(1);
        cfg.auth_rejection_time_initial = Some(Duration::from_millis(100));
        cfg.preferred = pqc_preferred_kex(&self.pqc_mode);
        cfg.keys = vec![host_key];
        Arc::new(cfg)
    }

    /// Bind `addr` and serve transparent SSH/SFTP proxy connections until the listener closes.
    pub async fn run_on_addr(mut self, addr: SocketAddr) -> Result<(), AppError> {
        let config = self.build_server_config().await;
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            AppError::Protocol(format!("failed to bind SSH gateway on {addr}: {e}"))
        })?;
        info!(%addr, "picket-gateway-ssh listening for native SSH/SFTP connections");
        self.run_on_socket(config, &listener)
            .await
            .map_err(|e| AppError::Protocol(format!("SSH gateway server exited with error: {e}")))
    }

    /// Run on an already-bound `TcpListener` (useful for tests binding `127.0.0.1:0`).
    pub async fn serve_listener(mut self, listener: &TcpListener) -> Result<(), AppError> {
        let config = self.build_server_config().await;
        self.run_on_socket(config, listener)
            .await
            .map_err(|e| AppError::Protocol(format!("SSH gateway server exited with error: {e}")))
    }
}

impl Server for SshGatewayServer {
    type Handler = SshClientHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        let client_ip = peer_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        SshClientHandler {
            deps: self.deps.clone(),
            client_ip,
            authenticated: None,
            channels: HashMap::new(),
        }
    }
}

struct AuthenticatedTarget {
    principal: AuthenticatedPrincipal,
    asset: AssetRow,
    account: AssetAccountRow,
    permit_port_forwarding: bool,
}

enum ChannelPipeline {
    Pending { term: String, cols: u16, rows: u16 },
    Interactive(mpsc::Sender<BridgeClientInput>),
    RawStream(mpsc::Sender<Bytes>),
}

pub struct SshClientHandler {
    deps: SshGatewayDeps,
    client_ip: String,
    authenticated: Option<AuthenticatedTarget>,
    channels: HashMap<ChannelId, ChannelPipeline>,
}

impl SshClientHandler {
    async fn authorize_target(
        &self,
        principal: &AuthenticatedPrincipal,
        asset: &AssetRow,
        os_account: &str,
        action: &str,
    ) -> Result<bool, AppError> {
        let tags: BTreeMap<String, String> =
            serde_json::from_value(asset.tags.clone()).unwrap_or_default();
        let has_approved_ticket = self
            .deps
            .repo
            .has_active_jit_ticket(principal.id, asset.id, os_account, action)
            .await?;
        let decision = self
            .deps
            .policy
            .authorize(
                &EvalPrincipal {
                    id: principal.id,
                    username: principal.username.clone(),
                    principal_type: principal.principal_type.as_str().to_string(),
                    role: principal.role.as_str().to_string(),
                    groups: principal.groups.clone(),
                },
                action,
                &EvalResource {
                    asset_id: asset.id,
                    asset_name: asset.name.clone(),
                    env: asset.env.clone(),
                    protocol: asset.protocol.clone(),
                    os_account: os_account.to_string(),
                    tags,
                },
                &EvalContext {
                    client_ip: self.client_ip.clone(),
                    mfa_verified: principal.mfa_verified,
                    local_hour: i64::from(Utc::now().hour()),
                    has_approved_ticket,
                },
            )
            .await?;
        Ok(decision.is_allowed())
    }

    async fn resolve_and_authorize(
        &self,
        login: &CompoundSshLogin,
        principal: AuthenticatedPrincipal,
    ) -> Result<AuthenticatedTarget, AppError> {
        let asset = self
            .deps
            .repo
            .find_asset_by_name(&login.target_asset)
            .await?
            .ok_or_else(|| {
                AppError::NotFound(format!("asset '{}' not found", login.target_asset))
            })?;
        let account = self
            .deps
            .repo
            .find_asset_account(asset.id, &login.target_os_user)
            .await?
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "managed account '{}@{}' not found",
                    login.target_os_user, asset.name
                ))
            })?;

        let allowed = self
            .authorize_target(&principal, &asset, &account.os_username, "ssh:connect")
            .await?;
        let _ = self
            .deps
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(principal.id),
                event_type: "ssh.gateway.connect",
                target_type: "asset",
                target_id: Some(&asset.name),
                client_ip: Some(&self.client_ip),
                decision: if allowed { "allow" } else { "deny" },
                detail: serde_json::json!({
                    "os_account": account.os_username,
                    "source": "native_ssh"
                }),
            })
            .await;

        if !allowed {
            return Err(AppError::Forbidden(format!(
                "Cedar policy denied ssh:connect to '{}@{}'",
                account.os_username, asset.name
            )));
        }

        let permit_port_forwarding = self
            .authorize_target(&principal, &asset, &account.os_username, "ssh:port_forward")
            .await
            .unwrap_or(false);

        Ok(AuthenticatedTarget {
            principal,
            asset,
            account,
            permit_port_forwarding,
        })
    }
}

impl server::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let Ok(login) = CompoundSshLogin::parse(user) else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };

        let Ok(principal) = self
            .deps
            .iam
            .verify_native_ssh_password(&login.picket_username, password, &self.client_ip)
            .await
        else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };

        match self.resolve_and_authorize(&login, principal).await {
            Ok(target) => {
                self.authenticated = Some(target);
                Ok(Auth::Accept)
            }
            Err(err) => {
                warn!(user = %user, error = %err, "native SSH authorization rejected");
                Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let Ok(login) = CompoundSshLogin::parse(user) else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };

        let Ok(Some(db_user)) = self
            .deps
            .repo
            .find_user_by_username(&login.picket_username)
            .await
        else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };

        let Some(stored_pub) = db_user.ssh_public_key.as_deref() else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };
        let Ok(parsed_pub) = russh::keys::PublicKey::from_openssh(stored_pub) else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };

        if parsed_pub.key_data() != key.public_key.key_data() || db_user.status != "active" {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }

        let groups = self
            .deps
            .repo
            .list_user_groups_for_user(db_user.id)
            .await
            .unwrap_or_default();
        let principal = AuthenticatedPrincipal {
            session_id: new_id_v7(),
            id: db_user.id,
            username: db_user.username,
            email: db_user.email,
            principal_type: picket_iam::session::parse_principal_type(&db_user.principal_type),
            sponsor_user_id: db_user.sponsor_user_id,
            role: picket_iam::session::parse_user_role(&db_user.role),
            mfa_verified: !db_user.totp_enabled,
            totp_enabled: db_user.totp_enabled,
            groups,
        };

        match self.resolve_and_authorize(&login, principal).await {
            Ok(target) => {
                self.authenticated = Some(target);
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }),
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        let Ok(login) = CompoundSshLogin::parse(user) else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };

        if let Err(err) = self
            .deps
            .ssh_ca
            .verify_client_ssh_cert(certificate, &login.picket_username)
            .await
        {
            warn!(user = %user, error = %err, "native SSH client certificate rejected");
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }

        let Ok(Some(db_user)) = self
            .deps
            .repo
            .find_user_by_username(&login.picket_username)
            .await
        else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        };
        if db_user.status != "active" {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }

        let groups = self
            .deps
            .repo
            .list_user_groups_for_user(db_user.id)
            .await
            .unwrap_or_default();
        let principal = AuthenticatedPrincipal {
            session_id: new_id_v7(),
            id: db_user.id,
            username: db_user.username,
            email: db_user.email,
            principal_type: picket_iam::session::parse_principal_type(&db_user.principal_type),
            sponsor_user_id: db_user.sponsor_user_id,
            role: picket_iam::session::parse_user_role(&db_user.role),
            mfa_verified: true,
            totp_enabled: db_user.totp_enabled,
            groups,
        };

        match self.resolve_and_authorize(&login, principal).await {
            Ok(target) => {
                info!(
                    user = %user,
                    key_id = %certificate.key_id(),
                    "native SSH passwordless client certificate authentication succeeded"
                );
                self.authenticated = Some(target);
                Ok(Auth::Accept)
            }
            Err(err) => {
                warn!(user = %user, error = %err, "native SSH certificate Cedar authorization rejected");
                Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.authenticated.is_none() {
            return Ok(());
        }
        let id = channel.id();
        self.channels.insert(
            id,
            ChannelPipeline::Pending {
                term: "xterm-256color".to_string(),
                cols: 120,
                rows: 40,
            },
        );
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Strictly block SSH port forwarding unless Cedar explicitly permits `ssh:port_forward`.
        let allowed = self
            .authenticated
            .as_ref()
            .is_some_and(|t| t.permit_port_forwarding);
        if !allowed {
            warn!(host = %host_to_connect, port = port_to_connect, "blocked unauthorized SSH direct-tcpip port forwarding");
            drop(reply);
            return Ok(());
        }
        drop(reply);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelPipeline::Pending {
            term: t,
            cols,
            rows,
        }) = self.channels.get_mut(&channel)
        {
            *t = term.to_string();
            *cols = u16::try_from(col_width).unwrap_or(120);
            *rows = u16::try_from(row_height).unwrap_or(40);
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(target) = self.authenticated.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let (term, cols, rows) = match self.channels.get(&channel) {
            Some(ChannelPipeline::Pending { term, cols, rows }) => (term.clone(), *cols, *rows),
            _ => ("xterm-256color".to_string(), 120, 40),
        };

        let session_id = new_id_v7();
        let Ok(upstream_handle) = self
            .deps
            .upstream
            .connect_and_authenticate(
                session_id,
                &target.principal.username,
                &target.asset,
                &target.account,
                target.permit_port_forwarding,
            )
            .await
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let Ok(upstream_ch) = upstream_handle.channel_open_session().await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if upstream_ch
            .request_pty(false, &term, u32::from(cols), u32::from(rows), 0, 0, &[])
            .await
            .is_err()
            || upstream_ch.request_shell(false).await.is_err()
        {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let started_at = Utc::now();
        let _ = self
            .deps
            .repo
            .create_session(&SessionRow {
                id: session_id,
                user_id: target.principal.id,
                principal_type: target.principal.principal_type.as_str().to_string(),
                sponsor_user_id: target.principal.sponsor_user_id,
                asset_id: target.asset.id,
                asset_account_id: Some(target.account.id),
                os_username: target.account.os_username.clone(),
                protocol: "ssh".to_string(),
                client_source: "native_ssh".to_string(),
                client_ip: self.client_ip.clone(),
                gateway_node_id: self.deps.node_id.clone(),
                status: "active".to_string(),
                ai_risk_summary: None,
                started_at,
                ended_at: None,
                close_reason: None,
            })
            .await;

        let (in_tx, in_rx) = mpsc::channel::<BridgeClientInput>(256);
        let (out_tx, mut out_rx) = mpsc::channel::<BridgeClientOutput>(256);
        self.channels
            .insert(channel, ChannelPipeline::Interactive(in_tx));
        session.channel_success(channel)?;

        let server_handle = session.handle();
        let ctx = BridgeContext {
            meta: ActiveSessionMeta {
                session_id,
                user_id: target.principal.id,
                username: target.principal.username.clone(),
                asset_id: target.asset.id,
                asset_name: target.asset.name.clone(),
                os_username: target.account.os_username.clone(),
                started_at,
            },
            client_ip: self.client_ip.clone(),
            cols,
            rows,
            repo: self.deps.repo.clone(),
            risk_matcher: self.deps.risk_matcher.clone(),
            command_writer: self.deps.command_writer.clone(),
            recording_store: self.deps.recording_store.clone(),
            registry: self.deps.registry.clone(),
        };

        // Keep upstream_handle alive for the duration of the channel.
        tokio::spawn(async move {
            let _keep_alive = upstream_handle;
            let _ = run_interactive_pty_bridge(upstream_ch, in_rx, out_tx, ctx).await;
        });

        tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                match msg {
                    BridgeClientOutput::Data(bytes) => {
                        if server_handle.data(channel, bytes.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    BridgeClientOutput::ExitStatus(code) => {
                        let _ = server_handle.exit_status_request(channel, code).await;
                    }
                    BridgeClientOutput::Terminated { .. } | BridgeClientOutput::Eof => {
                        let _ = server_handle.eof(channel).await;
                        let _ = server_handle.close(channel).await;
                        break;
                    }
                    BridgeClientOutput::Blocked { .. } => {}
                }
            }
        });

        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(target) = self.authenticated.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let command = String::from_utf8_lossy(data).to_string();
        let session_id = new_id_v7();

        // Evaluate command risk rules BEFORE opening upstream exec channel
        let risk = self.deps.risk_matcher.evaluate(&command).await;
        self.deps
            .command_writer
            .record(
                session_id,
                0,
                "exec",
                command.clone(),
                risk.disposition.as_str(),
            )
            .await;

        if matches!(
            risk.disposition,
            RiskDisposition::Block | RiskDisposition::TerminateSession
        ) {
            let rule = risk.matched_rule.unwrap_or_else(|| "policy".into());
            let banner = format_block_banner(&rule, &command);
            let _ = self
                .deps
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: Some(target.principal.id),
                    event_type: "ssh.exec.blocked",
                    target_type: "asset",
                    target_id: Some(&target.asset.name),
                    client_ip: Some(&self.client_ip),
                    decision: "deny",
                    detail: serde_json::json!({ "rule": rule, "command": command }),
                })
                .await;
            session.channel_success(channel)?;
            session.data(channel, banner)?;
            session.exit_status_request(channel, 126)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        let Ok(upstream_handle) = self
            .deps
            .upstream
            .connect_and_authenticate(
                session_id,
                &target.principal.username,
                &target.asset,
                &target.account,
                false,
            )
            .await
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let Ok(mut upstream_ch) = upstream_handle.channel_open_session().await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if upstream_ch.exec(true, data).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(64);
        self.channels
            .insert(channel, ChannelPipeline::RawStream(in_tx));
        session.channel_success(channel)?;

        let server_handle = session.handle();
        tokio::spawn(async move {
            let _keep_alive = upstream_handle;
            loop {
                tokio::select! {
                    maybe_in = in_rx.recv() => {
                        match maybe_in {
                            Some(b) => {
                                if upstream_ch.data(b.as_ref()).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = upstream_ch.eof().await;
                                break;
                            }
                        }
                    }
                    maybe_out = upstream_ch.wait() => {
                        match maybe_out {
                            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if server_handle.data(channel, data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                let _ = server_handle.exit_status_request(channel, exit_status).await;
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                                let _ = server_handle.eof(channel).await;
                                let _ = server_handle.close(channel).await;
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let Some(target) = self.authenticated.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let allowed_sftp = self
            .authorize_target(
                &target.principal,
                &target.asset,
                &target.account.os_username,
                "sftp:read",
            )
            .await
            .unwrap_or(false);
        if !allowed_sftp {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let session_id = new_id_v7();
        let Ok(upstream_handle) = self
            .deps
            .upstream
            .connect_and_authenticate(
                session_id,
                &target.principal.username,
                &target.asset,
                &target.account,
                false,
            )
            .await
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let Ok(mut upstream_ch) = upstream_handle.channel_open_session().await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if upstream_ch.request_subsystem(true, "sftp").await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(128);
        self.channels
            .insert(channel, ChannelPipeline::RawStream(in_tx));
        session.channel_success(channel)?;

        let server_handle = session.handle();
        let command_writer = self.deps.command_writer.clone();

        tokio::spawn(async move {
            let _keep_alive = upstream_handle;
            let mut tap = SftpTapInspector::new();
            loop {
                tokio::select! {
                    maybe_in = in_rx.recv() => {
                        match maybe_in {
                            Some(b) => {
                                for op in tap.inspect_client_bytes(&b) {
                                    command_writer.record(session_id, 0, "sftp", op, "allow").await;
                                }
                                if upstream_ch.data(b.as_ref()).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = upstream_ch.eof().await;
                                break;
                            }
                        }
                    }
                    maybe_out = upstream_ch.wait() => {
                        match maybe_out {
                            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if server_handle.data(channel, data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                                let _ = server_handle.eof(channel).await;
                                let _ = server_handle.close(channel).await;
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelPipeline::Interactive(tx)) = self.channels.get(&channel) {
            let _ = tx
                .send(BridgeClientInput::Resize {
                    cols: u16::try_from(col_width).unwrap_or(120),
                    rows: u16::try_from(row_height).unwrap_or(40),
                })
                .await;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.channels.get(&channel) {
            Some(ChannelPipeline::Interactive(tx)) => {
                let _ = tx
                    .send(BridgeClientInput::Data(Bytes::copy_from_slice(data)))
                    .await;
            }
            Some(ChannelPipeline::RawStream(tx)) => {
                let _ = tx.send(Bytes::copy_from_slice(data)).await;
            }
            _ => {}
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelPipeline::Interactive(tx)) = self.channels.remove(&channel) {
            let _ = tx.send(BridgeClientInput::Close).await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelPipeline::Interactive(tx)) = self.channels.remove(&channel) {
            let _ = tx.send(BridgeClientInput::Close).await;
        }
        Ok(())
    }
}
