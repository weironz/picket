//! Managed database discovery and native CLI launcher (`picket db ls` / `picket db connect`).
//!
//! Uses quote-free `+` compound login usernames (`<picket_user>+<asset>+<account>`) so pasted
//! commands work identically on Windows `cmd.exe`, PowerShell, macOS, and Linux.

use std::io;
use std::process::Command;

use clap::Subcommand;
use picket_api_types::AssetProtocol;
use picket_core::AppError;

use crate::api::PicketCliClient;
use crate::config::CliSessionConfig;
use crate::extract_host;

/// `picket db` subcommands (`tsh db` parity).
#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// List all managed PostgreSQL, MySQL, and Redis database assets.
    Ls,

    /// Connect to a managed PostgreSQL, MySQL, or Redis database via Picket's native DB gateway.
    Connect {
        /// Target database asset name
        asset: String,

        /// Target database account username (defaults to first configured account)
        #[arg(short = 'l', long)]
        account: Option<String>,

        /// Optional database name (for PostgreSQL defaults to account username)
        #[arg(short = 'd', long)]
        database: Option<String>,

        /// Picket PostgreSQL proxy gateway port
        #[arg(long, env = "PICKET_PG_PORT", default_value_t = 5433)]
        pg_port: u16,

        /// Picket MySQL proxy gateway port
        #[arg(long, env = "PICKET_MYSQL_PORT", default_value_t = 3307)]
        mysql_port: u16,

        /// Picket Redis proxy gateway port
        #[arg(long, env = "PICKET_REDIS_PORT", default_value_t = 6380)]
        redis_port: u16,

        /// Print the native database CLI command without executing it
        #[arg(long)]
        print_only: bool,
    },
}

/// Execute a `picket db` subcommand.
pub async fn execute_db(
    cfg: &CliSessionConfig,
    client: &PicketCliClient,
    cmd: DbCommand,
) -> Result<String, AppError> {
    match cmd {
        DbCommand::Ls => list_databases(client).await,
        DbCommand::Connect {
            asset,
            account,
            database,
            pg_port,
            mysql_port,
            redis_port,
            print_only,
        } => {
            connect_database(
                cfg, client, &asset, account, database, pg_port, mysql_port, redis_port, print_only,
            )
            .await
        }
    }
}

fn is_db_protocol(protocol: AssetProtocol) -> bool {
    matches!(
        protocol,
        AssetProtocol::Postgres | AssetProtocol::Mysql | AssetProtocol::Redis
    )
}

async fn list_databases(client: &PicketCliClient) -> Result<String, AppError> {
    let assets = client.list_assets().await?;
    let mut out = format!(
        "{:<24} {:<10} {:<8} {:<16} {:<22} {}\n",
        "NAME", "PROTO", "ENV", "ROUTING", "ENDPOINT", "ACCOUNTS"
    );
    for a in assets.into_iter().filter(|a| is_db_protocol(a.protocol)) {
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
            "{:<24} {:<10} {:<8} {:<16} {:<22} {}\n",
            a.name,
            a.protocol.as_str(),
            a.env.as_str(),
            routing,
            format!("{}:{}", a.host, a.port),
            accounts
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn connect_database(
    cfg: &CliSessionConfig,
    client: &PicketCliClient,
    asset: &str,
    account: Option<String>,
    database: Option<String>,
    pg_port: u16,
    mysql_port: u16,
    redis_port: u16,
    print_only: bool,
) -> Result<String, AppError> {
    let assets = client.list_assets().await?;
    let target = assets
        .into_iter()
        .find(|a| a.name == asset)
        .ok_or_else(|| AppError::NotFound(format!("database asset '{asset}' not found")))?;

    if !is_db_protocol(target.protocol) {
        return Err(AppError::BadRequest(format!(
            "asset '{}' is protocol '{}', expected postgres, mysql, or redis",
            target.name,
            target.protocol.as_str()
        )));
    }

    let db_user = account
        .or_else(|| target.accounts.first().map(|a| a.os_username.clone()))
        .or_else(|| (target.protocol == AssetProtocol::Redis).then(|| "default".to_owned()))
        .ok_or_else(|| {
            AppError::BadRequest(format!(
                "no database account configured on asset '{asset}'; specify `--account <db_user>`"
            ))
        })?;

    let gw_host = extract_host(&cfg.server_url);
    let compound_user = format!("{}+{}+{}", cfg.username, target.name, db_user);

    match target.protocol {
        AssetProtocol::Postgres => {
            let dbname = database
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&db_user);
            let conninfo = format!(
                "host={gw_host} port={pg_port} user={compound_user} dbname={dbname} sslmode=require"
            );
            let display = format!("psql \"{conninfo}\"");
            if print_only {
                return Ok(display);
            }
            spawn_native_cli("psql", &[conninfo], &display)
        }
        AssetProtocol::Mysql => {
            let db_opt = database.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let mut args = vec![
                "-h".to_owned(),
                gw_host.clone(),
                "-P".to_owned(),
                mysql_port.to_string(),
                "-u".to_owned(),
                compound_user.clone(),
                "-p".to_owned(),
            ];
            let display = match db_opt {
                Some(db) => {
                    args.push(db.to_owned());
                    format!("mysql -h {gw_host} -P {mysql_port} -u {compound_user} -p {db}")
                }
                None => format!("mysql -h {gw_host} -P {mysql_port} -u {compound_user} -p"),
            };
            if print_only {
                return Ok(display);
            }
            spawn_native_cli("mysql", &args, &display)
        }
        AssetProtocol::Redis => {
            let args = vec![
                "-h".to_owned(),
                gw_host.clone(),
                "-p".to_owned(),
                redis_port.to_string(),
                "--user".to_owned(),
                compound_user.clone(),
                "--askpass".to_owned(),
            ];
            let display =
                format!("redis-cli -h {gw_host} -p {redis_port} --user {compound_user} --askpass");
            if print_only {
                return Ok(display);
            }
            spawn_native_cli("redis-cli", &args, &display)
        }
        other => Err(AppError::BadRequest(format!(
            "asset '{}' is protocol '{}', expected postgres, mysql, or redis",
            target.name,
            other.as_str()
        ))),
    }
}

fn spawn_native_cli(bin: &str, args: &[String], display: &str) -> Result<String, AppError> {
    let status = Command::new(bin).args(args).status().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            AppError::Internal(format!(
                "native client '{bin}' is not installed or not found in PATH; install '{bin}' or re-run with `--print-only` to copy the command: {display}"
            ))
        } else {
            AppError::Internal(format!("failed to spawn {bin}: {e}"))
        }
    })?;
    if !status.success() {
        return Err(AppError::Protocol(format!("{bin} exited with {status}")));
    }
    Ok(String::new())
}
