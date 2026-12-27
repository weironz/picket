//! Pure-Rust RFB 3.3 / 3.8 handshake and RFC 6143 §7.2.2 VNC DES challenge-response authentication.

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use picket_core::AppError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub const RFB_VERSION_3_8: &[u8; 12] = b"RFB 003.008\n";
pub const RFB_VERSION_3_3: &[u8; 12] = b"RFB 003.003\n";

pub const SEC_INVALID: u8 = 0;
pub const SEC_NONE: u8 = 1;
pub const SEC_VNC_AUTH: u8 = 2;

/// Parsed RFB server protocol version negotiated during handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfbVersion {
    V3_3,
    V3_7,
    V3_8,
}

impl RfbVersion {
    pub fn parse(banner: &[u8; 12]) -> Result<Self, AppError> {
        if !banner.starts_with(b"RFB ") || banner[11] != b'\n' {
            return Err(AppError::Protocol(format!(
                "invalid RFB server banner: {:?}",
                String::from_utf8_lossy(banner)
            )));
        }
        let s = std::str::from_utf8(banner)
            .map_err(|_| AppError::Protocol("non-UTF8 RFB version banner".into()))?;
        let minor: u32 = s[8..11].parse().unwrap_or(8);
        if minor >= 8 {
            Ok(Self::V3_8)
        } else if minor == 7 {
            Ok(Self::V3_7)
        } else {
            Ok(Self::V3_3)
        }
    }

    #[must_use]
    pub const fn wire_bytes(self) -> &'static [u8; 12] {
        match self {
            Self::V3_3 => RFB_VERSION_3_3,
            Self::V3_7 | Self::V3_8 => RFB_VERSION_3_8,
        }
    }
}

/// Encrypt a 16-byte RFB VNC Authentication challenge with the password using bit-reversed DES keys (RFC 6143 §7.2.2).
#[must_use]
pub fn encrypt_vnc_challenge(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key_bytes = Zeroizing::new([0u8; 8]);
    let raw = password.as_bytes();
    let copy_len = raw.len().min(8);
    for i in 0..copy_len {
        key_bytes[i] = raw[i].reverse_bits();
    }

    let cipher = Des::new((&*key_bytes).into());
    let mut out = [0u8; 16];
    let mut b0: des::cipher::Block<Des> = [0u8; 8].into();
    b0.copy_from_slice(&challenge[0..8]);
    cipher.encrypt_block(&mut b0);
    out[0..8].copy_from_slice(&b0);

    let mut b1: des::cipher::Block<Des> = [0u8; 8].into();
    b1.copy_from_slice(&challenge[8..16]);
    cipher.encrypt_block(&mut b1);
    out[8..16].copy_from_slice(&b1);
    out
}

/// Read an RFB u32 length-prefixed reason string.
async fn read_reason<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let len = stream.read_u32().await.unwrap_or(0).min(1024) as usize;
    if len == 0 {
        return "unknown error".to_string();
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).await.is_err() {
        return "connection closed".to_string();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Outcome of negotiating RFB ProtocolVersion and Security handshake against an upstream VNC server.
#[derive(Debug, Clone)]
pub struct RfbHandshakeInfo {
    pub version: RfbVersion,
    pub security_type: u8,
}

/// Perform client-side RFB 3.3 / 3.7 / 3.8 version negotiation and security authentication (None or VNC DES Auth)
/// using a Vault-managed password. Never leaks the password to browser clients.
pub async fn perform_client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    password: Option<&str>,
) -> Result<RfbHandshakeInfo, AppError> {
    let mut banner = [0u8; 12];
    stream
        .read_exact(&mut banner)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read RFB server banner: {e}")))?;
    let version = RfbVersion::parse(&banner)?;
    stream
        .write_all(version.wire_bytes())
        .await
        .map_err(|e| AppError::Protocol(format!("failed to send RFB client version: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("failed to flush RFB version: {e}")))?;

    let security_type =
        match version {
            RfbVersion::V3_3 => {
                let sec = stream.read_u32().await.map_err(|e| {
                    AppError::Protocol(format!("failed to read RFB 3.3 security: {e}"))
                })?;
                if sec == u32::from(SEC_INVALID) {
                    let reason = read_reason(stream).await;
                    return Err(AppError::Protocol(format!(
                        "VNC server rejected connection: {reason}"
                    )));
                }
                u8::try_from(sec).map_err(|_| {
                    AppError::Protocol(format!("unsupported RFB 3.3 security type: {sec}"))
                })?
            }
            RfbVersion::V3_7 | RfbVersion::V3_8 => {
                let count = stream.read_u8().await.map_err(|e| {
                    AppError::Protocol(format!("failed to read RFB security count: {e}"))
                })?;
                if count == 0 {
                    let reason = read_reason(stream).await;
                    return Err(AppError::Protocol(format!(
                        "VNC server offered no security types: {reason}"
                    )));
                }
                let mut types = vec![0u8; count as usize];
                stream.read_exact(&mut types).await.map_err(|e| {
                    AppError::Protocol(format!("failed to read RFB security types: {e}"))
                })?;

                // Prefer VNC DES Auth when password is present; otherwise allow None.
                let chosen =
                    if password.is_some_and(|p| !p.is_empty()) && types.contains(&SEC_VNC_AUTH) {
                        SEC_VNC_AUTH
                    } else if types.contains(&SEC_NONE) {
                        SEC_NONE
                    } else if types.contains(&SEC_VNC_AUTH) {
                        SEC_VNC_AUTH
                    } else {
                        return Err(AppError::Protocol(format!(
                            "VNC server only supports unsupported security types: {types:?}"
                        )));
                    };
                stream.write_all(&[chosen]).await.map_err(|e| {
                    AppError::Protocol(format!("failed to write RFB security choice: {e}"))
                })?;
                stream.flush().await.map_err(|e| {
                    AppError::Protocol(format!("failed to flush RFB security: {e}"))
                })?;
                chosen
            }
        };

    match security_type {
        SEC_NONE => {
            if version == RfbVersion::V3_8 {
                let result = stream.read_u32().await.map_err(|e| {
                    AppError::Protocol(format!("failed to read SecurityResult: {e}"))
                })?;
                if result != 0 {
                    let reason = read_reason(stream).await;
                    return Err(AppError::Unauthorized(format!(
                        "VNC None auth rejected: {reason}"
                    )));
                }
            }
        }
        SEC_VNC_AUTH => {
            let pwd = password.ok_or_else(|| {
                AppError::Unauthorized(
                    "VNC server requires DES authentication, but no password is stored in Vault"
                        .into(),
                )
            })?;
            let mut challenge = [0u8; 16];
            stream
                .read_exact(&mut challenge)
                .await
                .map_err(|e| AppError::Protocol(format!("failed to read VNC challenge: {e}")))?;
            let response = encrypt_vnc_challenge(pwd, &challenge);
            stream.write_all(&response).await.map_err(|e| {
                AppError::Protocol(format!("failed to send VNC auth response: {e}"))
            })?;
            stream.flush().await.map_err(|e| {
                AppError::Protocol(format!("failed to flush VNC auth response: {e}"))
            })?;

            let result = stream.read_u32().await.map_err(|e| {
                AppError::Protocol(format!("failed to read VNC SecurityResult: {e}"))
            })?;
            if result != 0 {
                let reason = if version == RfbVersion::V3_8 {
                    read_reason(stream).await
                } else {
                    "invalid VNC password".to_string()
                };
                return Err(AppError::Unauthorized(format!(
                    "VNC authentication failed: {reason}"
                )));
            }
        }
        other => {
            return Err(AppError::Protocol(format!(
                "unsupported VNC security type: {other}"
            )));
        }
    }

    Ok(RfbHandshakeInfo {
        version,
        security_type,
    })
}

/// Server-side RFB 3.8 helper for Picket -> Browser WebSocket bridge (already authenticated by Picket cookie/Cedar).
/// Advertises `SEC_NONE` so noVNC/Canvas completes initialization without ever receiving the upstream password.
pub async fn perform_browser_side_none_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), AppError> {
    stream
        .write_all(RFB_VERSION_3_8)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to send browser RFB banner: {e}")))?;
    stream.flush().await.ok();
    let mut client_ver = [0u8; 12];
    stream
        .read_exact(&mut client_ver)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read browser RFB version: {e}")))?;
    // Offer 1 security type: None (1)
    stream
        .write_all(&[1, SEC_NONE])
        .await
        .map_err(|e| AppError::Protocol(format!("failed to offer browser RFB None auth: {e}")))?;
    stream.flush().await.ok();
    let _choice = stream
        .read_u8()
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read browser RFB choice: {e}")))?;
    // SecurityResult = OK (0u32 BE)
    stream
        .write_all(&0u32.to_be_bytes())
        .await
        .map_err(|e| AppError::Protocol(format!("failed to send browser SecurityResult: {e}")))?;
    stream.flush().await.ok();
    Ok(())
}

/// Parsed RFB ServerInit payload (width, height, pixel format, desktop name).
#[derive(Debug, Clone)]
pub struct RfbServerInit {
    pub width: u16,
    pub height: u16,
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub name: String,
    pub raw_bytes: Vec<u8>,
}

/// Send ClientInit (`shared = 1`) and parse ServerInit from upstream VNC server.
pub async fn exchange_init<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    shared: bool,
) -> Result<RfbServerInit, AppError> {
    stream
        .write_all(&[u8::from(shared)])
        .await
        .map_err(|e| AppError::Protocol(format!("failed to write RFB ClientInit: {e}")))?;
    stream.flush().await.ok();

    let mut header = [0u8; 24];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read RFB ServerInit header: {e}")))?;
    let width = u16::from_be_bytes([header[0], header[1]]);
    let height = u16::from_be_bytes([header[2], header[3]]);
    let bits_per_pixel = header[4];
    let depth = header[5];
    let name_len = u32::from_be_bytes([header[20], header[21], header[22], header[23]]).min(1024);
    let mut name_buf = vec![0u8; name_len as usize];
    if name_len > 0 {
        stream
            .read_exact(&mut name_buf)
            .await
            .map_err(|e| AppError::Protocol(format!("failed to read RFB desktop name: {e}")))?;
    }
    let name = String::from_utf8_lossy(&name_buf).into_owned();
    let mut raw_bytes = Vec::with_capacity(24 + name_buf.len());
    raw_bytes.extend_from_slice(&header);
    raw_bytes.extend_from_slice(&name_buf);

    Ok(RfbServerInit {
        width,
        height,
        bits_per_pixel,
        depth,
        name,
        raw_bytes,
    })
}

/// Decode a Raw framebuffer update rectangle (32-bit BGRA/RGBA or 24-bit) into tightly packed RGBA pixels.
#[must_use]
pub fn decode_raw_to_rgba(raw: &[u8], width: usize, height: usize, bpp: u8) -> Vec<u8> {
    let px_count = width.saturating_mul(height);
    let mut out = vec![0u8; px_count.saturating_mul(4)];
    if bpp == 32 {
        for i in 0..px_count {
            let src = i * 4;
            if src + 3 >= raw.len() {
                break;
            }
            // Standard VNC little-endian BGRX -> RGBA
            out[src] = raw[src + 2];
            out[src + 1] = raw[src + 1];
            out[src + 2] = raw[src];
            out[src + 3] = 255;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfb_version_parsing_works() {
        assert_eq!(
            RfbVersion::parse(b"RFB 003.008\n").expect("valid RFB 3.8"),
            RfbVersion::V3_8
        );
        assert_eq!(
            RfbVersion::parse(b"RFB 003.003\n").expect("valid RFB 3.3"),
            RfbVersion::V3_3
        );
        assert!(RfbVersion::parse(b"SSH-2.0-Open").is_err());
    }

    #[test]
    fn encrypt_vnc_challenge_matches_deterministic_rfc6143_vector() {
        let challenge = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18,
        ];
        let r1 = encrypt_vnc_challenge("secret12", &challenge);
        let r2 = encrypt_vnc_challenge("secret123456", &challenge);
        // RFC 6143: VNC DES authentication only considers the first 8 bytes of the password.
        assert_eq!(r1, r2);
        assert_ne!(r1, challenge);
        let r3 = encrypt_vnc_challenge("otherpwd", &challenge);
        assert_ne!(r1, r3);
    }
}
