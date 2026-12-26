use std::io::{Read, Write};
use std::time::Instant;

use bytes::Bytes;
use chrono::Utc;
use picket_core::AppError;
use picket_db::{PicketRepo, RecordingRow};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::storage::RecordingStore;

pub const FORMAT_ASCIINEMA_V2_ZST: &str = "asciinema_v2_zst";

#[derive(Serialize)]
struct AsciinemaHeader<'a> {
    version: u8,
    width: u16,
    height: u16,
    timestamp: i64,
    title: &'a str,
}

/// Streaming `asciinema v2` session recorder compressed with `zstd` and integrity-protected via SHA-256.
pub struct AsciinemaRecorder {
    session_id: Uuid,
    started_instant: Instant,
    encoder: zstd::stream::write::Encoder<'static, Vec<u8>>,
}

/// Finalized recording metadata returned after archival.
#[derive(Debug, Clone)]
pub struct FinalizedRecording {
    pub object_key: String,
    pub size_bytes: i64,
    pub duration_ms: i64,
    pub sha256_checksum: String,
}

impl AsciinemaRecorder {
    pub fn start(session_id: Uuid, title: &str, width: u16, height: u16) -> Result<Self, AppError> {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3)
            .map_err(|e| AppError::Internal(format!("failed to init zstd encoder: {e}")))?;
        let header = AsciinemaHeader {
            version: 2,
            width: width.max(20),
            height: height.max(5),
            timestamp: Utc::now().timestamp(),
            title,
        };
        let mut line = serde_json::to_vec(&header)
            .map_err(|e| AppError::Internal(format!("failed to serialize cast header: {e}")))?;
        line.push(b'\n');
        encoder
            .write_all(&line)
            .map_err(|e| AppError::Internal(format!("failed to write cast header: {e}")))?;

        Ok(Self {
            session_id,
            started_instant: Instant::now(),
            encoder,
        })
    }

    /// Elapsed milliseconds since recording started (aligns command timeline with playback seek).
    #[must_use]
    pub fn elapsed_ms(&self) -> i64 {
        self.started_instant.elapsed().as_millis() as i64
    }

    /// Record an output (`"o"`) event frame.
    pub fn record_output(&mut self, data: &[u8]) -> Result<(), AppError> {
        if data.is_empty() {
            return Ok(());
        }
        let elapsed_secs = self.started_instant.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(data);
        let event = serde_json::json!([elapsed_secs, "o", text]);
        let mut line = serde_json::to_vec(&event)
            .map_err(|e| AppError::Internal(format!("failed to serialize cast event: {e}")))?;
        line.push(b'\n');
        self.encoder
            .write_all(&line)
            .map_err(|e| AppError::Internal(format!("failed to compress cast event: {e}")))?;
        Ok(())
    }

    /// Finish zstd compression and return `(compressed_bytes, sha256_hex, duration_ms)`.
    pub fn finish_bytes(self) -> Result<(Bytes, String, i64), AppError> {
        let duration_ms = self.elapsed_ms();
        let compressed = self
            .encoder
            .finish()
            .map_err(|e| AppError::Internal(format!("failed to finalize zstd cast stream: {e}")))?;
        let sha256_checksum = hex::encode(Sha256::digest(&compressed));
        Ok((Bytes::from(compressed), sha256_checksum, duration_ms))
    }

    /// Finish compression, compute SHA-256 checksum, upload to `RecordingStore`, and register in PostgreSQL.
    pub async fn finish_and_archive(
        self,
        store: &RecordingStore,
        repo: &PicketRepo,
    ) -> Result<FinalizedRecording, AppError> {
        let session_id = self.session_id;
        let (compressed, sha256_checksum, duration_ms) = self.finish_bytes()?;
        let size_bytes = compressed.len() as i64;
        let now = Utc::now();
        let object_key = format!(
            "recordings/{}/{}/{}.cast.zst",
            now.format("%Y"),
            now.format("%m"),
            session_id
        );

        store.put_bytes(&object_key, compressed).await?;

        repo.insert_recording(&RecordingRow {
            session_id,
            format: FORMAT_ASCIINEMA_V2_ZST.to_string(),
            object_key: object_key.clone(),
            size_bytes,
            duration_ms,
            sha256_checksum: sha256_checksum.clone(),
            created_at: now,
        })
        .await?;

        Ok(FinalizedRecording {
            object_key,
            size_bytes,
            duration_ms,
            sha256_checksum,
        })
    }
}

/// Verify stored `.cast.zst` SHA-256 integrity and decompress to standard `asciinema v2` UTF-8 text.
pub fn verify_and_decompress_cast(
    compressed: &[u8],
    expected_sha256: &str,
) -> Result<String, AppError> {
    let actual = hex::encode(Sha256::digest(compressed));
    if actual != expected_sha256 {
        return Err(AppError::Crypto(format!(
            "recording integrity check failed: expected sha256 {expected_sha256}, got {actual}"
        )));
    }
    let mut decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| AppError::Storage(format!("failed to init zstd decoder: {e}")))?;
    let mut out = String::new();
    decoder
        .read_to_string(&mut out)
        .map_err(|e| AppError::Storage(format!("failed to decompress cast stream: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use picket_core::new_id_v7;

    use super::*;

    #[test]
    fn compresses_verifies_and_decompresses_valid_asciinema_v2() {
        let sid = new_id_v7();
        let mut rec = AsciinemaRecorder::start(sid, "alice@prod-01", 120, 40).expect("start");
        rec.record_output(b"ops@target:~$ whoami\r\nops\r\n")
            .expect("record output");

        let compressed = rec.encoder.finish().expect("finish zstd");
        let digest = hex::encode(Sha256::digest(&compressed));

        let plain = verify_and_decompress_cast(&compressed, &digest).expect("decompress ok");
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines.len(), 2);

        let hdr: serde_json::Value = serde_json::from_str(lines[0]).expect("valid JSON header");
        assert_eq!(hdr["version"], 2);
        assert_eq!(hdr["width"], 120);
        assert_eq!(hdr["height"], 40);

        let ev: serde_json::Value = serde_json::from_str(lines[1]).expect("valid JSON event");
        assert_eq!(ev[1], "o");
        assert!(ev[2].as_str().expect("str").contains("whoami"));

        // Tampering with a single byte must fail SHA-256 verification
        assert!(verify_and_decompress_cast(&compressed, "deadbeef").is_err());
    }
}
