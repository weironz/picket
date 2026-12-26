//! Zero-Trust operations CLI (`picket`) supporting login, asset discovery, JIT requests, agent status, and native SSH proxy launch.

pub mod api;
pub mod config;
pub mod tui;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use clap::{Parser, Subcommand};
use picket_api_types::{AccessRequestStatus, AssetProtocol, CreateAccessRequestPayload};
use picket_core::AppError;

use crate::api::PicketCliClient;
use crate::config::CliSessionConfig;
use crate::tui::{TuiLaunchAction, run_workstation_tui};

#[derive(Debug, Parser)]
#[command(
    name = "picket",
    version,
    about = "Picket Zero-Trust PAM CLI & Workstation (login / ls / ssh / db / kubeconfig / ui / request / agents)"
)]
pub struct PicketCli {
    /// Path to CLI session config file (defaults to ~/.config/picket/session.json)
    #[arg(long, global = true, env = "PICKET_CLI_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: PicketCommand,
}

#[derive(Debug, Subcommand)]
pub enum PicketCommand {
    /// Authenticate against a Picket Control Plane and save an encrypted-at-rest 0600 session file.
    Login {
        /// Control Plane base URL (e.g. https://picket.example.com or http://10.1.30.49:8888)
        #[arg(long, env = "PICKET_SERVER_URL")]
        server: String,

        /// Picket username
        #[arg(short, long)]
        user: String,

        /// Password (if omitted, reads from stdin or PICKET_PASSWORD env)
        #[arg(short, long, env = "PICKET_PASSWORD")]
        password: Option<String>,

        /// Optional 6-digit TOTP MFA code
        #[arg(long)]
        totp: Option<String>,
    },

    /// Display currently logged-in Picket identity.
    Whoami,

    /// List managed assets with environment, auth mode, tunnel routing, and accounts.
    Ls {
        /// Optional environment filter (dev | staging | prod)
        #[arg(long)]
        env: Option<String>,

        /// Optional substring filter on asset name or host
        #[arg(long)]
        filter: Option<String>,
    },

    /// Connect to a managed asset via Picket's native SSH proxy gateway (`2222`).
    Ssh {
        /// Target asset name
        asset: String,

        /// Target OS account username (e.g. ops, root)
        #[arg(short = 'l', long, default_value = "ops")]
        account: String,

        /// Picket SSH proxy gateway port
        #[arg(long, env = "PICKET_SSH_PORT", default_value_t = 2222)]
        gateway_port: u16,

        /// Print the ssh command without executing it
        #[arg(long)]
        print_only: bool,
    },

    /// Submit a JIT temporary privileged access request (optionally waiting for approval).
    Request {
        /// Target asset name
        asset: String,

        /// Target OS username
        #[arg(short = 'l', long, default_value = "ops")]
        account: String,

        /// Cedar action (ssh:connect | sftp:read | sftp:write | ssh:port_forward)
        #[arg(long, default_value = "ssh:connect")]
        action: String,

        /// Requested validity duration in minutes (5..1440)
        #[arg(short = 'd', long, default_value_t = 60)]
        duration: i32,

        /// Justification / incident ticket ID
        #[arg(short = 'r', long)]
        reason: String,

        /// Poll until an administrator approves or denies the request
        #[arg(long)]
        wait: bool,
    },

    /// List enrolled reverse-tunnel Edge Agents and their online status.
    Agents,

    /// Connect to a managed PostgreSQL or MySQL database via Picket's transparent SQL proxy (:5433 / :3307).
    Db {
        /// Target database asset name
        asset: String,

        /// Target database account username (defaults to first configured account)
        #[arg(short = 'l', long)]
        account: Option<String>,

        /// Optional database name (defaults to account username)
        #[arg(short = 'd', long)]
        database: Option<String>,

        /// Override Picket DB proxy port (defaults to 5433 for postgres, 3307 for mysql)
        #[arg(long)]
        gateway_port: Option<u16>,

        /// Print the psql/mysql command without executing it
        #[arg(long)]
        print_only: bool,
    },

    /// Export a ready-to-use Zero-Trust kubeconfig YAML for a managed Kubernetes cluster asset.
    Kubeconfig {
        /// Target Kubernetes asset name
        asset: String,

        /// Write kubeconfig YAML to a file (0600 on Unix) instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Launch the interactive full-screen Zero-Trust Terminal Workstation (`ratatui`).
    Ui,
}

/// Execute a parsed CLI command and return formatted output text (for clean CLI & test assertions).
pub async fn execute(cli: PicketCli) -> Result<String, AppError> {
    let config_path = cli.config.unwrap_or_else(CliSessionConfig::default_path);

    match cli.command {
        PicketCommand::Login {
            server,
            user,
            password,
            totp,
        } => {
            let pw = match password {
                Some(p) => p,
                None => prompt_line(&format!("Password for {user}: "))?,
            };
            let client = PicketCliClient::new(&server, None)?;
            let (resp, cookie) = client.login(&user, &pw, totp).await?;
            let saved = CliSessionConfig {
                server_url: server.trim().trim_end_matches('/').to_owned(),
                username: user.clone(),
                session_cookie: cookie,
            };
            saved.save(&config_path)?;
            let mut cert_note = String::new();
            if !resp.mfa_required
                && let Ok(auth_client) = PicketCliClient::from_session(&saved)
                && let Ok((key_path, valid_before)) =
                    provision_client_ssh_cert(&auth_client, &config_path).await
            {
                cert_note = format!(
                    "\nShort-lived SSH cert cached: {} (valid until {})",
                    key_path.display(),
                    valid_before.format("%Y-%m-%d %H:%M UTC")
                );
            }
            let role = resp
                .user
                .as_ref()
                .map(|u| u.role.as_str())
                .unwrap_or("member");
            Ok(format!(
                "Logged in as '{}' (role: {}, mfa_required: {}) -> saved session to {}{}",
                user,
                role,
                resp.mfa_required,
                config_path.display(),
                cert_note
            ))
        }
        PicketCommand::Whoami => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            let me = client.me().await?;
            if let Some(u) = me.user {
                Ok(format!(
                    "User: {}\nRole: {}\nGroups: {}\nServer: {}",
                    u.username,
                    u.role.as_str(),
                    u.groups.join(", "),
                    cfg.server_url
                ))
            } else {
                Err(AppError::Unauthorized(
                    "CLI session expired; please run `picket login`".into(),
                ))
            }
        }
        PicketCommand::Ls { env, filter } => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            let assets = client.list_assets().await?;
            let env_lc = env.as_deref().map(str::to_lowercase);
            let filter_lc = filter.as_deref().map(str::to_lowercase);

            let mut out = format!(
                "{:<24} {:<9} {:<8} {:<8} {:<16} {:<22} {}\n",
                "NAME", "PROTO", "ENV", "AUTH", "ROUTING", "ENDPOINT", "ACCOUNTS"
            );
            for a in assets {
                if let Some(ref e) = env_lc
                    && a.env.as_str() != e
                {
                    continue;
                }
                if let Some(ref f) = filter_lc
                    && !a.name.to_lowercase().contains(f)
                    && !a.host.to_lowercase().contains(f)
                {
                    continue;
                }
                let routing = match a.agent_id {
                    Some(aid) => format!("tunnel:{}", &aid.to_string()[..8]),
                    None => "direct".to_owned(),
                };
                let accounts = a
                    .accounts
                    .iter()
                    .map(|acc| acc.os_username.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                out.push_str(&format!(
                    "{:<24} {:<9} {:<8} {:<8} {:<16} {:<22} {}\n",
                    a.name,
                    a.protocol.as_str(),
                    a.env.as_str(),
                    a.auth_mode.as_str(),
                    routing,
                    format!("{}:{}", a.host, a.port),
                    accounts
                ));
            }
            Ok(out)
        }
        PicketCommand::Ssh {
            asset,
            account,
            gateway_port,
            print_only,
        } => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let gw_host = extract_host(&cfg.server_url);
            let compound_user = format!("{}+{}+{}", cfg.username, asset, account);
            let (key_path, cert_path) = client_ssh_cert_paths(&config_path);
            let has_cert = key_path.exists() && cert_path.exists();
            let cmd_display = if has_cert {
                format!(
                    "ssh -i {} -p {gateway_port} {compound_user}@{gw_host}",
                    key_path.display()
                )
            } else {
                format!("ssh -p {gateway_port} {compound_user}@{gw_host}")
            };
            if print_only {
                return Ok(cmd_display);
            }
            let mut cmd = Command::new("ssh");
            if has_cert {
                cmd.arg("-i").arg(&key_path);
            }
            let status = cmd
                .arg("-p")
                .arg(gateway_port.to_string())
                .arg(format!("{compound_user}@{gw_host}"))
                .status()
                .map_err(|e| AppError::Internal(format!("failed to spawn local ssh: {e}")))?;
            if !status.success() {
                return Err(AppError::Protocol(format!(
                    "ssh exited with status {status}"
                )));
            }
            Ok(String::new())
        }
        PicketCommand::Request {
            asset,
            account,
            action,
            duration,
            reason,
            wait,
        } => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            let assets = client.list_assets().await?;
            let target = assets
                .into_iter()
                .find(|a| a.name == asset)
                .ok_or_else(|| AppError::NotFound(format!("asset '{asset}' not found")))?;

            let created = client
                .create_jit_request(&CreateAccessRequestPayload {
                    asset_id: target.id,
                    os_username: account,
                    action,
                    reason,
                    duration_mins: duration,
                })
                .await?;

            if !wait {
                return Ok(format!(
                    "JIT request submitted: id={} target={}@{} status={} duration={}m",
                    created.id,
                    created.os_username,
                    created.asset_name,
                    created.status.as_str(),
                    created.duration_mins
                ));
            }

            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let all = client.list_jit_requests().await?;
                if let Some(curr) = all.into_iter().find(|r| r.id == created.id) {
                    match curr.status {
                        AccessRequestStatus::Pending => continue,
                        AccessRequestStatus::Approved => {
                            return Ok(format!(
                                "JIT request APPROVED: id={} expires_at={:?}",
                                curr.id, curr.expires_at
                            ));
                        }
                        other => {
                            return Err(AppError::Forbidden(format!(
                                "JIT request ended with status '{}' ({})",
                                other.as_str(),
                                curr.decision_note
                            )));
                        }
                    }
                }
            }
        }
        PicketCommand::Agents => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            let agents = client.list_agents().await?;
            let mut out = format!(
                "{:<24} {:<10} {:<10} {:<26} {}\n",
                "NAME", "STATUS", "MODE", "ALLOWED CIDRS", "LAST HEARTBEAT"
            );
            for ag in agents {
                let hb = ag
                    .last_heartbeat_at
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_else(|| "never".to_owned());
                out.push_str(&format!(
                    "{:<24} {:<10} {:<10} {:<26} {}\n",
                    ag.name,
                    ag.status.as_str(),
                    ag.mode.as_str(),
                    ag.allowed_cidrs.join(","),
                    hb
                ));
            }
            Ok(out)
        }
        PicketCommand::Db {
            asset,
            account,
            database,
            gateway_port,
            print_only,
        } => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            let assets = client.list_assets().await?;
            let target = assets
                .into_iter()
                .find(|a| a.name == asset)
                .ok_or_else(|| AppError::NotFound(format!("database asset '{asset}' not found")))?;

            let db_user = account
                .or_else(|| target.accounts.first().map(|a| a.os_username.clone()))
                .ok_or_else(|| {
                    AppError::BadRequest(format!(
                        "no database account configured on asset '{asset}'; specify `-l <db_user>`"
                    ))
                })?;
            let gw_host = extract_host(&cfg.server_url);
            let compound_user = format!("{}+{}+{}", cfg.username, target.name, db_user);

            match target.protocol {
                AssetProtocol::Postgres => {
                    let port = gateway_port.unwrap_or(5433);
                    let dbname = database.unwrap_or_else(|| db_user.clone());
                    let conninfo = format!(
                        "host={gw_host} port={port} user={compound_user} dbname={dbname} sslmode=prefer"
                    );
                    let display = format!("psql \"{conninfo}\"");
                    if print_only {
                        return Ok(display);
                    }
                    let status = Command::new("psql")
                        .arg(conninfo)
                        .status()
                        .map_err(|e| AppError::Internal(format!("failed to spawn psql: {e}")))?;
                    if !status.success() {
                        return Err(AppError::Protocol(format!("psql exited with {status}")));
                    }
                    Ok(String::new())
                }
                AssetProtocol::Mysql => {
                    let port = gateway_port.unwrap_or(3307);
                    let display = format!(
                        "mysql -h {gw_host} -P {port} -u {compound_user} -p --enable-cleartext-plugin"
                    );
                    if print_only {
                        return Ok(display);
                    }
                    let status = Command::new("mysql")
                        .args([
                            "-h",
                            &gw_host,
                            "-P",
                            &port.to_string(),
                            "-u",
                            &compound_user,
                            "-p",
                            "--enable-cleartext-plugin",
                        ])
                        .status()
                        .map_err(|e| AppError::Internal(format!("failed to spawn mysql: {e}")))?;
                    if !status.success() {
                        return Err(AppError::Protocol(format!("mysql exited with {status}")));
                    }
                    Ok(String::new())
                }
                other => Err(AppError::BadRequest(format!(
                    "asset '{}' is protocol '{}', expected postgres or mysql",
                    target.name,
                    other.as_str()
                ))),
            }
        }
        PicketCommand::Kubeconfig { asset, output } => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            let assets = client.list_assets().await?;
            let target = assets
                .into_iter()
                .find(|a| a.name == asset && a.protocol == AssetProtocol::K8s)
                .ok_or_else(|| {
                    AppError::NotFound(format!("Kubernetes asset '{asset}' not found"))
                })?;

            let yaml = client.fetch_kubeconfig(target.id).await?;
            if let Some(path) = output {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        AppError::Storage(format!("failed to create directory: {e}"))
                    })?;
                }
                std::fs::write(&path, &yaml).map_err(|e| {
                    AppError::Storage(format!(
                        "failed to write kubeconfig to {}: {e}",
                        path.display()
                    ))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                Ok(format!(
                    "Wrote Zero-Trust kubeconfig for '{}' to {}\nRun: kubectl --kubeconfig={} get pods",
                    target.name,
                    path.display(),
                    path.display()
                ))
            } else {
                Ok(yaml)
            }
        }
        PicketCommand::Ui => {
            let cfg = CliSessionConfig::load(&config_path)?;
            let client = PicketCliClient::from_session(&cfg)?;
            match run_workstation_tui(&cfg, &client).await? {
                None => Ok(String::new()),
                Some(TuiLaunchAction::Ssh { asset, account }) => {
                    Box::pin(execute(PicketCli {
                        config: Some(config_path),
                        command: PicketCommand::Ssh {
                            asset,
                            account,
                            gateway_port: 2222,
                            print_only: false,
                        },
                    }))
                    .await
                }
                Some(TuiLaunchAction::Db { asset, account }) => {
                    Box::pin(execute(PicketCli {
                        config: Some(config_path),
                        command: PicketCommand::Db {
                            asset,
                            account: Some(account),
                            database: None,
                            gateway_port: None,
                            print_only: false,
                        },
                    }))
                    .await
                }
                Some(TuiLaunchAction::Kubeconfig { asset }) => {
                    Box::pin(execute(PicketCli {
                        config: Some(config_path),
                        command: PicketCommand::Kubeconfig {
                            asset,
                            output: None,
                        },
                    }))
                    .await
                }
            }
        }
    }
}

fn prompt_line(prompt: &str) -> Result<String, AppError> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| AppError::Internal(format!("failed to read stdin: {e}")))?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_owned())
}

pub(crate) fn extract_host(server_url: &str) -> String {
    let rest = server_url
        .trim()
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(server_url);
    let authority = rest.split('/').next().unwrap_or("127.0.0.1");
    authority
        .split(':')
        .next()
        .unwrap_or("127.0.0.1")
        .to_owned()
}

fn client_ssh_cert_paths(config_path: &std::path::Path) -> (PathBuf, PathBuf) {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    (dir.join("id_ed25519"), dir.join("id_ed25519-cert.pub"))
}

async fn provision_client_ssh_cert(
    client: &PicketCliClient,
    config_path: &std::path::Path,
) -> Result<(PathBuf, chrono::DateTime<chrono::Utc>), AppError> {
    let (key_path, cert_path) = client_ssh_cert_paths(config_path);
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| AppError::Internal(format!("failed to create key dir: {e}")))?;
    }

    let priv_key = if key_path.exists() {
        let raw = std::fs::read_to_string(&key_path)
            .map_err(|e| AppError::Internal(format!("failed to read SSH private key: {e}")))?;
        russh::keys::PrivateKey::from_openssh(raw)
            .map_err(|e| AppError::Crypto(format!("invalid cached SSH private key: {e}")))?
    } else {
        let mut rng = rand::rng();
        let key = russh::keys::PrivateKey::random(&mut rng, russh::keys::Algorithm::Ed25519)
            .map_err(|e| AppError::Crypto(format!("failed to generate Ed25519 key: {e}")))?;
        let pem = key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .map_err(|e| AppError::Crypto(format!("failed to encode Ed25519 key: {e}")))?;
        std::fs::write(&key_path, pem.as_bytes())
            .map_err(|e| AppError::Internal(format!("failed to write SSH key: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        key
    };

    let pub_openssh = priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| AppError::Crypto(format!("failed to encode SSH public key: {e}")))?;
    let issued = client
        .issue_ssh_cert(&picket_api_types::IssueSshCertRequest {
            public_key: pub_openssh,
            ttl_secs: Some(8 * 3600),
        })
        .await?;

    std::fs::write(&cert_path, format!("{}\n", issued.certificate.trim()))
        .map_err(|e| AppError::Internal(format!("failed to write SSH cert file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o600));
    }

    Ok((key_path, issued.valid_before))
}
