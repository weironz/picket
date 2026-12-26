//! Graphical RDP session recording & Zstd-compressed PNG tile replay (`picket-gateway-rdp`).
//!
//! Each framebuffer update (`GraphicsUpdate` rect or session banner frame) is encoded as a pure-Rust
//! PNG tile, timestamped relative to session start, and archived on session close as a SHA-256
//! checksummed Zstd-compressed NDJSON stream (`rdp/{session_id}.rdp.zst`) in `RecordingStore`.

use std::io::Write;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use chrono::Utc;
use picket_audit::RecordingStore;
use picket_core::AppError;
use picket_db::{PicketRepo, RecordingRow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Maximum recorded PNG frames per RDP session to cap memory usage cleanly.
const MAX_RECORDED_FRAMES: usize = 4_000;

/// Format identifier persisted in `recordings.format` for RDP graphical recordings.
pub const RDP_RECORDING_FORMAT: &str = "rdp-frames-v1";

/// One timestamped graphical PNG tile captured from an RDP session framebuffer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RdpRecordedFrame {
    pub offset_ms: u64,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub png_base64: String,
}

/// Crop a dirty rectangle `(x, y, w, h)` from a full `RgbA32` framebuffer (`full_width` stride)
/// and encode it as a pure-Rust PNG image.
pub fn encode_rgba_rect_to_png(
    rgba: &[u8],
    full_width: u16,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
) -> Result<Vec<u8>, AppError> {
    if w == 0 || h == 0 || full_width == 0 {
        return Err(AppError::Protocol("empty RDP graphics rect".into()));
    }
    let full_w = usize::from(full_width);
    let x_us = usize::from(x);
    let y_us = usize::from(y);
    let w_us = usize::from(w);
    let h_us = usize::from(h);

    let stride = full_w
        .checked_mul(4)
        .ok_or_else(|| AppError::Protocol("framebuffer stride overflow".into()))?;
    let required_rows = y_us
        .checked_add(h_us)
        .ok_or_else(|| AppError::Protocol("framebuffer height overflow".into()))?;
    if x_us + w_us > full_w || required_rows.saturating_mul(stride) > rgba.len() {
        return Err(AppError::Protocol(format!(
            "RDP graphics rect ({x},{y} {w}x{h}) exceeds framebuffer bounds (full_w={full_width}, len={})",
            rgba.len()
        )));
    }

    let mut cropped = Vec::with_capacity(w_us * h_us * 4);
    for row in y_us..(y_us + h_us) {
        let row_start = row * stride + x_us * 4;
        let row_end = row_start + w_us * 4;
        cropped.extend_from_slice(&rgba[row_start..row_end]);
    }

    encode_tight_rgba_to_png(&cropped, u32::from(w), u32::from(h))
}

/// Render a compact solid-color RGBA PNG tile (used for status/keyframe snapshots and unit tests).
pub fn render_solid_png_frame(
    width: u16,
    height: u16,
    rgba_color: [u8; 4],
) -> Result<Vec<u8>, AppError> {
    if width == 0 || height == 0 {
        return Err(AppError::Protocol("empty PNG frame dimensions".into()));
    }
    let pixels = usize::from(width) * usize::from(height);
    let mut buf = Vec::with_capacity(pixels * 4);
    for _ in 0..pixels {
        buf.extend_from_slice(&rgba_color);
    }
    encode_tight_rgba_to_png(&buf, u32::from(width), u32::from(height))
}

fn encode_tight_rgba_to_png(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| AppError::Internal(format!("PNG header encode failed: {e}")))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| AppError::Internal(format!("PNG pixel encode failed: {e}")))?;
    }
    Ok(out)
}

/// In-memory accumulator for timestamped RDP graphical frames that flushes to `RecordingStore` on close.
pub struct RdpGraphicalRecorder {
    session_id: Uuid,
    started_at: Instant,
    frames: Vec<RdpRecordedFrame>,
}

impl RdpGraphicalRecorder {
    #[must_use]
    pub fn new(session_id: Uuid) -> Self {
        Self {
            session_id,
            started_at: Instant::now(),
            frames: Vec::new(),
        }
    }

    /// Record a PNG tile and return the timestamped frame ready for WebSocket streaming.
    pub fn record_png_tile(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        png_bytes: &[u8],
    ) -> RdpRecordedFrame {
        let offset_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let frame = RdpRecordedFrame {
            offset_ms,
            x,
            y,
            width,
            height,
            png_base64: BASE64_STD.encode(png_bytes),
        };
        if self.frames.len() < MAX_RECORDED_FRAMES {
            self.frames.push(frame.clone());
        }
        frame
    }

    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Compress all recorded frames into Zstd NDJSON, upload to `RecordingStore`,
    /// and persist the SHA-256 metadata row in PostgreSQL `recordings`.
    pub async fn finish_and_store(
        &self,
        store: &RecordingStore,
        repo: &PicketRepo,
    ) -> Result<Option<String>, AppError> {
        if self.frames.is_empty() {
            return Ok(None);
        }

        let mut ndjson = Vec::new();
        for frame in &self.frames {
            serde_json::to_writer(&mut ndjson, frame)
                .map_err(|e| AppError::Internal(format!("RDP frame serialize error: {e}")))?;
            ndjson
                .write_all(b"\n")
                .map_err(|e| AppError::Internal(format!("RDP frame newline error: {e}")))?;
        }

        let compressed = zstd::stream::encode_all(ndjson.as_slice(), 3)
            .map_err(|e| AppError::Internal(format!("RDP recording zstd compress error: {e}")))?;

        let sha256_hex = compute_sha256_hex(&compressed);
        let object_key = format!("rdp/{}.rdp.zst", self.session_id);
        let size_bytes = i64::try_from(compressed.len()).unwrap_or(i64::MAX);
        let duration_ms = i64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(i64::MAX);

        store
            .put_bytes(&object_key, Bytes::from(compressed))
            .await?;

        repo.insert_recording(&RecordingRow {
            session_id: self.session_id,
            format: RDP_RECORDING_FORMAT.to_owned(),
            object_key: object_key.clone(),
            size_bytes,
            duration_ms,
            sha256_checksum: sha256_hex,
            created_at: Utc::now(),
        })
        .await?;

        Ok(Some(object_key))
    }
}

/// Verify SHA-256 checksum, Zstd-decompress, and decode an archived RDP graphical recording.
pub fn decode_rdp_recording_zst(
    compressed: &[u8],
    expected_sha256: &str,
) -> Result<Vec<RdpRecordedFrame>, AppError> {
    let actual = compute_sha256_hex(compressed);
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(AppError::Storage(format!(
            "RDP recording checksum mismatch: expected {expected_sha256}, got {actual}"
        )));
    }

    let raw = zstd::stream::decode_all(compressed)
        .map_err(|e| AppError::Storage(format!("RDP recording zstd decompress failed: {e}")))?;
    let text = String::from_utf8(raw)
        .map_err(|e| AppError::Storage(format!("RDP recording UTF-8 decode failed: {e}")))?;

    let mut frames = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let frame: RdpRecordedFrame = serde_json::from_str(trimmed)
            .map_err(|e| AppError::Storage(format!("RDP frame JSON parse failed: {e}")))?;
        frames.push(frame);
    }
    Ok(frames)
}

fn compute_sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_rgba_crop_and_decode_zst_roundtrip() {
        // 4x4 RGBA framebuffer
        let mut fb = vec![0u8; 4 * 4 * 4];
        for px in fb.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&[0x10, 0x20, 0x30, 0xff]);
        }

        let png_bytes = encode_rgba_rect_to_png(&fb, 4, 1, 1, 2, 2).expect("encode crop");
        // Verify PNG magic signature
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");

        let mut rec = RdpGraphicalRecorder::new(Uuid::nil());
        let f1 = rec.record_png_tile(1, 1, 2, 2, &png_bytes);
        assert_eq!(rec.frame_count(), 1);

        let line = format!("{}\n", serde_json::to_string(&f1).expect("json"));
        let compressed = zstd::stream::encode_all(line.as_bytes(), 3).expect("zstd");
        let sha = compute_sha256_hex(&compressed);

        let decoded = decode_rdp_recording_zst(&compressed, &sha).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].x, 1);
        assert_eq!(decoded[0].y, 1);
        assert_eq!(decoded[0].width, 2);
        assert_eq!(decoded[0].height, 2);
        assert_eq!(decoded[0].png_base64, f1.png_base64);

        // Tampered checksum must fail
        assert!(decode_rdp_recording_zst(&compressed, "0000").is_err());
    }
}
