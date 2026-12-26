//! Pure-Rust TPKT (RFC 1006) + X.224 Connection Request/Confirm + MS-RDPBCGR Negotiation codec.

use picket_core::AppError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_RDP: u32 = 0x0000_0000;
pub const PROTOCOL_SSL: u32 = 0x0000_0001;
pub const PROTOCOL_HYBRID: u32 = 0x0000_0002;

const TPKT_VERSION: u8 = 3;
const X224_TPDU_CR: u8 = 0xE0;
const X224_TPDU_CC: u8 = 0xD0;
const TYPE_RDP_NEG_REQ: u8 = 0x01;
const TYPE_RDP_NEG_RSP: u8 = 0x02;
const TYPE_RDP_NEG_FAILURE: u8 = 0x03;

/// Negotiated RDP security transport returned by the upstream server in X.224 Connection Confirm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpSecurityProtocol {
    StandardRdp,
    Tls,
    HybridNla,
}

impl RdpSecurityProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StandardRdp => "standard_rdp",
            Self::Tls => "tls",
            Self::HybridNla => "hybrid_nla",
        }
    }
}

/// Encode a TPKT + X.224 Connection Request PDU with routing cookie (`mstshash=<user>`)
/// and MS-RDPBCGR `RDP_NEG_REQ` advertising Standard RDP + TLS + Hybrid NLA.
#[must_use]
pub fn encode_x224_connection_request(username: &str, requested_protocols: u32) -> Vec<u8> {
    let safe_user: String = username
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(9)
        .collect();
    let cookie = format!("Cookie: mstshash={safe_user}\r\n");

    // X.224 CR fixed header (6 bytes after LI) + cookie + 8-byte RDP_NEG_REQ
    let x224_body_len = 6 + cookie.len() + 8;
    let total_len = 4 + 1 + x224_body_len;

    let mut buf = Vec::with_capacity(total_len);
    // TPKT header (4 bytes)
    buf.push(TPKT_VERSION);
    buf.push(0x00);
    buf.extend_from_slice(&(u16::try_from(total_len).unwrap_or(0)).to_be_bytes());
    // X.224 Length Indicator (excluding LI itself)
    buf.push(u8::try_from(x224_body_len).unwrap_or(0));
    // X.224 CR TPDU
    buf.push(X224_TPDU_CR);
    buf.extend_from_slice(&0u16.to_be_bytes()); // DST-REF
    buf.extend_from_slice(&0x1234u16.to_be_bytes()); // SRC-REF
    buf.push(0x00); // Class 0
    // Routing cookie
    buf.extend_from_slice(cookie.as_bytes());
    // RDP_NEG_REQ (8 bytes)
    buf.push(TYPE_RDP_NEG_REQ);
    buf.push(0x00); // flags
    buf.extend_from_slice(&8u16.to_le_bytes()); // length
    buf.extend_from_slice(&requested_protocols.to_le_bytes());
    buf
}

/// Encode a valid TPKT + X.224 Connection Confirm PDU (used by servers & unit/E2E mock tests).
#[must_use]
pub fn encode_x224_connection_confirm(selected_protocol: u32) -> Vec<u8> {
    let x224_body_len = 6 + 8;
    let total_len = 4 + 1 + x224_body_len;
    let mut buf = Vec::with_capacity(total_len);
    buf.push(TPKT_VERSION);
    buf.push(0x00);
    buf.extend_from_slice(&(u16::try_from(total_len).unwrap_or(0)).to_be_bytes());
    buf.push(u8::try_from(x224_body_len).unwrap_or(0));
    buf.push(X224_TPDU_CC);
    buf.extend_from_slice(&0x1234u16.to_be_bytes());
    buf.extend_from_slice(&0x5678u16.to_be_bytes());
    buf.push(0x00);
    // RDP_NEG_RSP (8 bytes)
    buf.push(TYPE_RDP_NEG_RSP);
    buf.push(0x00);
    buf.extend_from_slice(&8u16.to_le_bytes());
    buf.extend_from_slice(&selected_protocol.to_le_bytes());
    buf
}

/// Parse a TPKT + X.224 Connection Confirm frame returned by an upstream RDP server.
pub fn parse_x224_connection_confirm(frame: &[u8]) -> Result<RdpSecurityProtocol, AppError> {
    if frame.len() < 11 {
        return Err(AppError::Protocol(format!(
            "X.224 Connection Confirm too short ({} bytes)",
            frame.len()
        )));
    }
    if frame[0] != TPKT_VERSION {
        return Err(AppError::Protocol(format!(
            "unexpected TPKT version 0x{:02x}",
            frame[0]
        )));
    }
    let tpdu_code = frame[5] & 0xF0;
    if tpdu_code != X224_TPDU_CC {
        return Err(AppError::Protocol(format!(
            "expected X.224 Connection Confirm (0xD0), got 0x{:02x}",
            frame[5]
        )));
    }
    // Optional RDP Negotiation Response/Failure starts at byte 11
    if frame.len() >= 19 {
        let neg_type = frame[11];
        let val = u32::from_le_bytes([frame[15], frame[16], frame[17], frame[18]]);
        match neg_type {
            TYPE_RDP_NEG_RSP => {
                return Ok(match val {
                    PROTOCOL_HYBRID => RdpSecurityProtocol::HybridNla,
                    PROTOCOL_SSL => RdpSecurityProtocol::Tls,
                    _ => RdpSecurityProtocol::StandardRdp,
                });
            }
            TYPE_RDP_NEG_FAILURE => {
                return Err(AppError::Protocol(format!(
                    "upstream RDP server rejected security negotiation (failure code 0x{val:08x})"
                )));
            }
            _ => {}
        }
    }
    Ok(RdpSecurityProtocol::StandardRdp)
}

/// Read a single TPKT frame (4-byte header + payload) from an async stream.
pub async fn read_tpkt_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, AppError> {
    let mut hdr = [0u8; 4];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read TPKT header: {e}")))?;
    if hdr[0] != TPKT_VERSION {
        return Err(AppError::Protocol(format!(
            "invalid TPKT version byte 0x{:02x}",
            hdr[0]
        )));
    }
    let total_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if total_len < 4 {
        return Err(AppError::Protocol(format!(
            "invalid TPKT frame length {total_len}"
        )));
    }
    let mut frame = vec![0u8; total_len];
    frame[..4].copy_from_slice(&hdr);
    reader
        .read_exact(&mut frame[4..])
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read TPKT payload: {e}")))?;
    Ok(frame)
}

/// Perform TPKT + X.224 Connection Request/Confirm handshake with an upstream RDP server.
pub async fn perform_x224_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    username: &str,
) -> Result<RdpSecurityProtocol, AppError> {
    let req =
        encode_x224_connection_request(username, PROTOCOL_RDP | PROTOCOL_SSL | PROTOCOL_HYBRID);
    stream
        .write_all(&req)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to write X.224 CR: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("failed to flush X.224 CR: {e}")))?;

    let resp = read_tpkt_frame(stream).await?;
    parse_x224_connection_confirm(&resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x224_request_and_confirm_roundtrip() {
        let req = encode_x224_connection_request("administrator", PROTOCOL_SSL | PROTOCOL_HYBRID);
        assert_eq!(req[0], 3);
        assert_eq!(req[5], X224_TPDU_CR);

        let cc_tls = encode_x224_connection_confirm(PROTOCOL_SSL);
        assert_eq!(
            parse_x224_connection_confirm(&cc_tls).expect("parse tls"),
            RdpSecurityProtocol::Tls
        );

        let cc_nla = encode_x224_connection_confirm(PROTOCOL_HYBRID);
        assert_eq!(
            parse_x224_connection_confirm(&cc_nla).expect("parse nla"),
            RdpSecurityProtocol::HybridNla
        );
    }
}
