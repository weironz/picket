use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use picket_core::AppError;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const ERR_CIDR_NOT_ALLOWED: &str = "cidr_not_allowed";
pub const ERR_DIAL_FAILED: &str = "dial_failed";
const MAX_CONTROL_FRAME_LEN: usize = 16 * 1024;

/// Initial control frame sent by `picket-server` over a newly opened Yamux stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelOpenRequest {
    pub target_host: String,
    pub target_port: u16,
    pub session_id: Uuid,
}

/// Handshake response sent by `picket-agent` after validating CIDR policy and dialing TCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelOpenResponse {
    pub ok: bool,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl TunnelOpenResponse {
    #[must_use]
    pub const fn ok() -> Self {
        Self {
            ok: true,
            error_code: None,
            error: None,
        }
    }

    #[must_use]
    pub fn err(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error_code: Some(code.into()),
            error: Some(message.into()),
        }
    }
}

/// Write a length-prefixed (`u32` big-endian) JSON control frame to a stream.
pub async fn write_control_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)
        .map_err(|e| AppError::Protocol(format!("failed to serialize tunnel frame: {e}")))?;
    if payload.len() > MAX_CONTROL_FRAME_LEN {
        return Err(AppError::Protocol(
            "tunnel control frame exceeds 16 KiB limit".into(),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| AppError::Protocol("tunnel control frame too large".into()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| AppError::Protocol(format!("failed to write tunnel frame length: {e}")))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to write tunnel frame body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("failed to flush tunnel frame: {e}")))?;
    Ok(())
}

/// Read a length-prefixed (`u32` big-endian) JSON control frame from a stream.
pub async fn read_control_frame<R, T>(reader: &mut R) -> Result<T, AppError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read tunnel frame length: {e}")))?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| AppError::Protocol("invalid tunnel frame length".into()))?;
    if len == 0 || len > MAX_CONTROL_FRAME_LEN {
        return Err(AppError::Protocol(format!(
            "invalid tunnel control frame length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read tunnel frame body: {e}")))?;
    serde_json::from_slice(&buf)
        .map_err(|e| AppError::Protocol(format!("failed to parse tunnel frame JSON: {e}")))
}

/// Enforces target IP/CIDR allowlist on `picket-agent` to prevent SSRF and lateral movement.
#[derive(Debug, Clone)]
pub struct CidrGuard {
    nets: Vec<IpNet>,
}

impl CidrGuard {
    /// Parse a list of CIDR strings (or bare IP addresses, normalized to `/32` or `/128`).
    pub fn from_cidrs(cidrs: &[String]) -> Result<Self, AppError> {
        let mut nets = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                nets.push(net);
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                nets.push(IpNet::from(ip));
            } else {
                return Err(AppError::BadRequest(format!(
                    "invalid CIDR or IP entry '{trimmed}'"
                )));
            }
        }
        if nets.is_empty() {
            return Err(AppError::BadRequest(
                "at least one allowed CIDR is required".into(),
            ));
        }
        Ok(Self { nets })
    }

    #[must_use]
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|net| net.contains(&ip))
    }

    /// Resolve `host:port` and return a validated `SocketAddr` ONLY if all resolved IPs are within `allowed_cidrs`.
    pub async fn resolve_and_validate(
        &self,
        host: &str,
        port: u16,
    ) -> Result<SocketAddr, (&'static str, String)> {
        if port == 0 {
            return Err((ERR_DIAL_FAILED, "target port must be non-zero".into()));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if self.is_ip_allowed(ip) {
                return Ok(SocketAddr::new(ip, port));
            }
            return Err((
                ERR_CIDR_NOT_ALLOWED,
                format!("target IP {ip} is outside agent allowed_cidrs"),
            ));
        }

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| {
                (
                    ERR_DIAL_FAILED,
                    format!("failed to resolve target '{host}:{port}': {e}"),
                )
            })?
            .collect();
        if resolved.is_empty() {
            return Err((
                ERR_DIAL_FAILED,
                format!("target host '{host}' resolved to no addresses"),
            ));
        }
        for addr in &resolved {
            if !self.is_ip_allowed(addr.ip()) {
                return Err((
                    ERR_CIDR_NOT_ALLOWED,
                    format!(
                        "resolved target IP {} for '{host}' is outside agent allowed_cidrs",
                        addr.ip()
                    ),
                ));
            }
        }
        Ok(resolved[0])
    }
}

/// Shared Yamux configuration tuned for multiplexed SSH/SFTP sessions over WebSocket.
#[must_use]
pub fn yamux_config() -> yamux::Config {
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(1024);
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_guard_enforces_host_and_subnet_boundaries() {
        let host_guard =
            CidrGuard::from_cidrs(&["127.0.0.1/32".into(), "::1/128".into()]).expect("host guard");
        assert!(host_guard.is_ip_allowed("127.0.0.1".parse().expect("ip")));
        assert!(!host_guard.is_ip_allowed("10.1.30.49".parse().expect("ip")));

        let subnet_guard = CidrGuard::from_cidrs(&["10.1.30.0/24".into()]).expect("subnet guard");
        assert!(subnet_guard.is_ip_allowed("10.1.30.49".parse().expect("ip")));
        assert!(!subnet_guard.is_ip_allowed("10.2.0.1".parse().expect("ip")));
    }
}
