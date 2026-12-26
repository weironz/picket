use std::fs;
use std::path::{Path, PathBuf};

use picket_core::AppError;
use serde::{Deserialize, Serialize};

/// Persisted CLI session configuration saved at `~/.config/picket/session.json` (`0600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliSessionConfig {
    pub server_url: String,
    pub username: String,
    pub session_cookie: String,
}

impl CliSessionConfig {
    #[must_use]
    pub fn default_path() -> PathBuf {
        if let Ok(custom) = std::env::var("PICKET_CLI_CONFIG")
            && !custom.trim().is_empty()
        {
            return PathBuf::from(custom);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_owned());
        PathBuf::from(home)
            .join(".config")
            .join("picket")
            .join("session.json")
    }

    pub fn save(&self, path: &Path) -> Result<(), AppError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                AppError::Storage(format!(
                    "failed to create config dir '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| AppError::Internal(format!("serialize CLI session: {e}")))?;
        write_secret_file(path, &data)
    }

    pub fn load(path: &Path) -> Result<Self, AppError> {
        let data = fs::read(path).map_err(|e| {
            AppError::Unauthorized(format!(
                "no saved CLI session at '{}' (run `picket login` first): {e}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&data)
            .map_err(|e| AppError::Config(format!("invalid CLI session JSON: {e}")))
    }
}

#[cfg(unix)]
fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), AppError> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, data)
        .map_err(|e| AppError::Storage(format!("failed to write '{}': {e}", path.display())))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        AppError::Storage(format!("failed to chmod 0600 '{}': {e}", path.display()))
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), AppError> {
    fs::write(path, data)
        .map_err(|e| AppError::Storage(format!("failed to write '{}': {e}", path.display())))?;
    Ok(())
}
