//! Kubernetes cluster discovery and short-lived X.509 certificate login (`picket kube ls` / `picket kube login`).

use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use picket_api_types::AssetProtocol;
use picket_core::AppError;

use crate::api::PicketCliClient;

/// `picket kube` subcommands (`tsh kube` parity).
#[derive(Debug, Subcommand)]
pub enum KubeCommand {
    /// List all managed Kubernetes cluster assets.
    Ls,

    /// Issue a short-lived X.509 client certificate and write a ready-to-use kubeconfig file.
    Login {
        /// Target Kubernetes cluster asset name
        cluster: String,

        /// Destination kubeconfig file path (defaults to $KUBECONFIG or ~/.kube/config)
        #[arg(long)]
        kubeconfig: Option<PathBuf>,

        /// Optional requested certificate validity duration in seconds
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
}

/// Execute a `picket kube` subcommand.
pub async fn execute_kube(client: &PicketCliClient, cmd: KubeCommand) -> Result<String, AppError> {
    match cmd {
        KubeCommand::Ls => list_clusters(client).await,
        KubeCommand::Login {
            cluster,
            kubeconfig,
            ttl_secs,
        } => login_cluster(client, &cluster, kubeconfig, ttl_secs).await,
    }
}

async fn list_clusters(client: &PicketCliClient) -> Result<String, AppError> {
    let assets = client.list_assets().await?;
    let mut out = format!(
        "{:<24} {:<8} {:<16} {:<28} {}\n",
        "CLUSTER", "ENV", "ROUTING", "ENDPOINT", "ACCOUNTS"
    );
    for a in assets
        .into_iter()
        .filter(|a| a.protocol == AssetProtocol::K8s)
    {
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
            "{:<24} {:<8} {:<16} {:<28} {}\n",
            a.name,
            a.env.as_str(),
            routing,
            format!("{}:{}", a.host, a.port),
            accounts
        ));
    }
    Ok(out)
}

async fn login_cluster(
    client: &PicketCliClient,
    cluster: &str,
    kubeconfig: Option<PathBuf>,
    ttl_secs: Option<u64>,
) -> Result<String, AppError> {
    let assets = client.list_assets().await?;
    let target = assets
        .into_iter()
        .find(|a| a.name == cluster && a.protocol == AssetProtocol::K8s)
        .ok_or_else(|| {
            AppError::NotFound(format!("Kubernetes cluster asset '{cluster}' not found"))
        })?;

    let (yaml, expires_summary, auth_mode) =
        match client.issue_k8s_client_cert(target.id, ttl_secs).await {
            Ok(cert) => (
                cert.kubeconfig_yaml,
                cert.expires_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                "x509-client-cert",
            ),
            Err(err @ (AppError::Unauthorized(_) | AppError::Forbidden(_))) => return Err(err),
            Err(_) => {
                let fallback_yaml = client.fetch_kubeconfig(target.id).await?;
                (
                    fallback_yaml,
                    "session-bound".to_owned(),
                    "session-token-fallback",
                )
            }
        };

    let explicit_target = kubeconfig.is_some();
    let dest_path = kubeconfig.unwrap_or_else(default_kubeconfig_path);
    let backup_path = write_kubeconfig_file(&dest_path, &yaml, !explicit_target)?;

    let mut summary = format!(
        "Logged into Kubernetes cluster '{}'\nAuth mode:  {}\nKubeconfig: {}\nExpires at: {}\nRun:        kubectl --kubeconfig={} get pods",
        target.name,
        auth_mode,
        dest_path.display(),
        expires_summary,
        dest_path.display()
    );
    if let Some(bak) = backup_path {
        summary.push_str(&format!("\nBackup:     {}", bak.display()));
    }
    Ok(summary)
}

/// Resolve the default kubeconfig path from `$KUBECONFIG` (first entry) or `~/.kube/config`.
#[must_use]
pub fn default_kubeconfig_path() -> PathBuf {
    let sep = if cfg!(windows) { ';' } else { ':' };
    if let Ok(raw) = std::env::var("KUBECONFIG")
        && let Some(first) = raw.split(sep).map(str::trim).find(|p| !p.is_empty())
    {
        return PathBuf::from(first);
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_owned());
    PathBuf::from(home).join(".kube").join("config")
}

/// Write a kubeconfig YAML file with `0600` permissions on Unix, optionally backing up an existing file.
pub fn write_kubeconfig_file(
    path: &Path,
    yaml: &str,
    backup_if_exists: bool,
) -> Result<Option<PathBuf>, AppError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            AppError::Storage(format!(
                "failed to create kubeconfig directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let mut backup_written = None;
    if backup_if_exists && path.exists() {
        let mut bak_os = path.as_os_str().to_os_string();
        bak_os.push(".picket.bak");
        let bak_path = PathBuf::from(bak_os);
        fs::copy(path, &bak_path).map_err(|e| {
            AppError::Storage(format!(
                "failed to back up existing kubeconfig '{}' to '{}': {e}",
                path.display(),
                bak_path.display()
            ))
        })?;
        set_owner_only_permissions(&bak_path);
        backup_written = Some(bak_path);
    }

    fs::write(path, yaml).map_err(|e| {
        AppError::Storage(format!(
            "failed to write kubeconfig to '{}': {e}",
            path.display()
        ))
    })?;
    set_owner_only_permissions(path);

    Ok(backup_written)
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_kubeconfig_sets_permissions_and_optional_backup() {
        let dir = std::env::temp_dir().join(format!("picket-kube-test-{}", uuid::Uuid::now_v7()));
        let cfg_path = dir.join("kubeconfig.yaml");

        // Direct write without backup
        let bak = write_kubeconfig_file(&cfg_path, "apiVersion: v1\nkind: Config\n", false)
            .expect("write initial");
        assert!(bak.is_none());
        assert_eq!(
            fs::read_to_string(&cfg_path).expect("read"),
            "apiVersion: v1\nkind: Config\n"
        );

        // Overwrite with backup enabled
        let bak2 =
            write_kubeconfig_file(&cfg_path, "apiVersion: v1\nkind: Config\n# updated\n", true)
                .expect("write updated");
        let bak_path = bak2.expect("expected backup path");
        assert!(bak_path.exists());
        assert_eq!(
            fs::read_to_string(&bak_path).expect("read backup"),
            "apiVersion: v1\nkind: Config\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
