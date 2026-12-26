use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use picket_api_types::{AgentMode, EnrollAgentResponse};
use picket_core::AppError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Persisted credentials and policy metadata stored in `--state-dir/agent.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AgentState {
    pub(crate) server_url: String,
    pub(crate) agent_id: Uuid,
    pub(crate) agent_name: String,
    pub(crate) mode: AgentMode,
    pub(crate) allowed_cidrs: Vec<String>,
    pub(crate) auth_token: String,
    pub(crate) cert_fingerprint: String,
    pub(crate) cert_expires_at: DateTime<Utc>,
}

impl AgentState {
    pub(crate) fn save_enrollment(
        state_dir: &Path,
        server_url: &str,
        resp: &EnrollAgentResponse,
    ) -> Result<Self, AppError> {
        fs::create_dir_all(state_dir).map_err(|e| {
            AppError::Storage(format!(
                "failed to create agent state dir '{}': {e}",
                state_dir.display()
            ))
        })?;

        write_secret_file(&state_dir.join("agent.key"), resp.key_pem.as_bytes())?;
        fs::write(state_dir.join("agent.crt"), resp.cert_pem.as_bytes())
            .map_err(|e| AppError::Storage(format!("failed to write agent.crt: {e}")))?;
        fs::write(state_dir.join("ca.crt"), resp.ca_cert_pem.as_bytes())
            .map_err(|e| AppError::Storage(format!("failed to write ca.crt: {e}")))?;

        let state = Self {
            server_url: server_url.trim().trim_end_matches('/').to_owned(),
            agent_id: resp.agent.id,
            agent_name: resp.agent.name.clone(),
            mode: resp.agent.mode,
            allowed_cidrs: resp.agent.allowed_cidrs.clone(),
            auth_token: resp.auth_token.clone(),
            cert_fingerprint: resp.agent.cert_fingerprint.clone(),
            cert_expires_at: resp.cert_expires_at,
        };

        let json = serde_json::to_vec_pretty(&state)
            .map_err(|e| AppError::Internal(format!("failed to serialize agent state: {e}")))?;
        write_secret_file(&state_file_path(state_dir), &json)?;
        Ok(state)
    }

    pub(crate) fn load(state_dir: &Path) -> Result<Self, AppError> {
        let path = state_file_path(state_dir);
        let bytes = fs::read(&path).map_err(|e| {
            AppError::Config(format!(
                "failed to read agent state '{}' (run `picket-agent enroll` first): {e}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&bytes)
            .map_err(|e| AppError::Config(format!("invalid agent state JSON: {e}")))
    }
}

fn state_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("agent.json")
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
