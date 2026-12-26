//! WASM-safe shared API DTOs, identity attribution types, and WebSocket binary frame codec.
//!
//! Must remain free of native server runtime dependencies (`tokio`, `sqlx`, `russh`)
//! so `picket-web` compiles cleanly to `wasm32-unknown-unknown`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Principal classification supporting both human operators and Phase 2 AI Agents (PAM for AI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalType {
    Human,
    Service,
    AiAgent,
}

/// Service health check payload returned by `/healthz` and `/api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub service: String,
    pub version: String,
    pub role: String,
    pub status: String,
    pub timestamp: DateTime<Utc>,
}

/// Summary identity attribution carried across sessions and audit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorSummary {
    pub principal_id: Uuid,
    pub username: String,
    pub principal_type: PrincipalType,
    pub sponsor_user_id: Option<Uuid>,
}

/// Control messages carried over tag `0x02` of the terminal WebSocket protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TerminalControlSignal {
    CommandBlocked { rule_name: String, reason: String },
    SessionTerminated { reason: String },
    Ping { seq: u64 },
    Pong { seq: u64 },
}

/// Binary WebSocket frame protocol between `picket-web` (`xterm.js`) and `picket-server`.
///
/// Wire layout:
/// - `0x00 + raw bytes` -> PTY stdin/stdout stream
/// - `0x01 + u16 cols (BE) + u16 rows (BE)` -> Terminal window resize
/// - `0x02 + UTF-8 JSON` -> `TerminalControlSignal`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalWsFrame {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Control(TerminalControlSignal),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameCodecError {
    #[error("empty terminal websocket frame")]
    EmptyFrame,
    #[error("unknown terminal websocket frame tag: 0x{0:02x}")]
    UnknownTag(u8),
    #[error("invalid resize frame payload length: expected 4 bytes, got {0}")]
    InvalidResizeLength(usize),
    #[error("invalid control signal JSON: {0}")]
    InvalidControlJson(String),
}

impl TerminalWsFrame {
    pub const TAG_DATA: u8 = 0x00;
    pub const TAG_RESIZE: u8 = 0x01;
    pub const TAG_CONTROL: u8 = 0x02;

    pub fn encode(&self) -> Result<Vec<u8>, FrameCodecError> {
        match self {
            Self::Data(payload) => {
                let mut buf = Vec::with_capacity(1 + payload.len());
                buf.push(Self::TAG_DATA);
                buf.extend_from_slice(payload);
                Ok(buf)
            }
            Self::Resize { cols, rows } => {
                let mut buf = Vec::with_capacity(5);
                buf.push(Self::TAG_RESIZE);
                buf.extend_from_slice(&cols.to_be_bytes());
                buf.extend_from_slice(&rows.to_be_bytes());
                Ok(buf)
            }
            Self::Control(signal) => {
                let json = serde_json::to_vec(signal)
                    .map_err(|e| FrameCodecError::InvalidControlJson(e.to_string()))?;
                let mut buf = Vec::with_capacity(1 + json.len());
                buf.push(Self::TAG_CONTROL);
                buf.extend_from_slice(&json);
                Ok(buf)
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FrameCodecError> {
        let (&tag, rest) = bytes.split_first().ok_or(FrameCodecError::EmptyFrame)?;
        match tag {
            Self::TAG_DATA => Ok(Self::Data(rest.to_vec())),
            Self::TAG_RESIZE => {
                if rest.len() != 4 {
                    return Err(FrameCodecError::InvalidResizeLength(rest.len()));
                }
                let cols = u16::from_be_bytes([rest[0], rest[1]]);
                let rows = u16::from_be_bytes([rest[2], rest[3]]);
                Ok(Self::Resize { cols, rows })
            }
            Self::TAG_CONTROL => {
                let signal = serde_json::from_slice(rest)
                    .map_err(|e| FrameCodecError::InvalidControlJson(e.to_string()))?;
                Ok(Self::Control(signal))
            }
            other => Err(FrameCodecError::UnknownTag(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_terminal_ws_frames() {
        let frames = [
            TerminalWsFrame::Data(b"ls -la\r\n".to_vec()),
            TerminalWsFrame::Resize {
                cols: 120,
                rows: 40,
            },
            TerminalWsFrame::Control(TerminalControlSignal::CommandBlocked {
                rule_name: "deny-rm-root".to_string(),
                reason: "High-risk destructive command blocked by policy".to_string(),
            }),
        ];

        for frame in frames {
            let encoded = frame.encode().expect("frame should encode");
            let decoded = TerminalWsFrame::decode(&encoded).expect("frame should decode");
            assert_eq!(frame, decoded);
        }
    }
}
