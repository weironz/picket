use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use picket_api_types::{CreateWebhookChannelRequest, WebhookChannelDto, WebhookProvider};
use picket_core::{AppError, new_id_v7};
use picket_db::{PgPool, WebhookChannelRow};
use picket_vault::VaultService;
use serde::Serialize;
use sha2::Sha256;
use tracing::{debug, warn};
use uuid::Uuid;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

/// Structured notification emitted on JIT access lifecycle transitions.
#[derive(Debug, Clone, Serialize)]
pub struct JitWebhookEvent {
    pub event: String,
    pub request_id: Uuid,
    pub requester: String,
    pub approver: Option<String>,
    pub asset_name: String,
    pub os_username: String,
    pub action: String,
    pub duration_mins: i32,
    pub reason: String,
    pub status: String,
    pub decision_note: String,
    pub occurred_at: DateTime<Utc>,
}

/// Manages Vault-sealed webhook channels and dispatches notifications to WeCom, Feishu, DingTalk, or generic HMAC endpoints.
#[derive(Clone)]
pub struct WebhookNotifier {
    pool: PgPool,
    vault: VaultService,
    http: reqwest::Client,
}

impl WebhookNotifier {
    pub fn new(pool: PgPool, vault: VaultService) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build webhook HTTP client: {e}")))?;
        Ok(Self { pool, vault, http })
    }

    pub async fn list_channels(&self) -> Result<Vec<WebhookChannelDto>, AppError> {
        let rows = sqlx::query_as::<_, WebhookChannelRow>(
            "SELECT * FROM webhook_channels ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list webhook channels: {e}")))?;
        Ok(rows.into_iter().map(row_to_dto).collect())
    }

    pub async fn create_channel(
        &self,
        created_by: Uuid,
        req: &CreateWebhookChannelRequest,
    ) -> Result<WebhookChannelDto, AppError> {
        let name = req.name.trim();
        let url = req.webhook_url.trim();
        if name.is_empty() || !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(AppError::BadRequest(
                "webhook channel name and valid http(s) URL are required".into(),
            ));
        }

        let id = new_id_v7();
        let url_aad = webhook_url_aad(id);
        let sealed_url = self.vault.seal_bytes(&url_aad, url.as_bytes()).await?;

        let (sec_ct, sec_nonce, sec_dek) = if let Some(secret) = req
            .signing_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let sec_aad = webhook_secret_aad(id);
            let sealed_sec = self.vault.seal_bytes(&sec_aad, secret.as_bytes()).await?;
            (
                Some(sealed_sec.ciphertext),
                Some(sealed_sec.nonce),
                Some(sealed_sec.dek_id),
            )
        } else {
            (None, None, None)
        };

        let row = sqlx::query_as::<_, WebhookChannelRow>(
            "INSERT INTO webhook_channels \
             (id, name, provider, webhook_url_enc, webhook_nonce, webhook_dek_id, \
              signing_secret_enc, signing_nonce, signing_dek_id, is_enabled, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, $10) \
             RETURNING *",
        )
        .bind(id)
        .bind(name)
        .bind(req.provider.as_str())
        .bind(sealed_url.ciphertext)
        .bind(sealed_url.nonce)
        .bind(sealed_url.dek_id)
        .bind(sec_ct)
        .bind(sec_nonce)
        .bind(sec_dek)
        .bind(created_by)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") {
                AppError::Conflict(format!("webhook channel '{name}' already exists"))
            } else {
                AppError::Storage(format!("failed to create webhook channel: {e}"))
            }
        })?;

        Ok(row_to_dto(row))
    }

    pub async fn delete_channel(&self, id: Uuid) -> Result<(), AppError> {
        let res = sqlx::query("DELETE FROM webhook_channels WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to delete webhook channel: {e}")))?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound("webhook channel not found".into()));
        }
        Ok(())
    }

    /// Fire-and-forget async broadcast to all enabled webhook channels.
    pub fn spawn_notify(&self, event: JitWebhookEvent) {
        let notifier = self.clone();
        tokio::spawn(async move {
            if let Err(err) = notifier.dispatch_event(&event).await {
                warn!(error = %err, request_id = %event.request_id, "webhook dispatch failed");
            }
        });
    }

    /// Synchronously dispatch a JIT event to all enabled webhook channels (useful in tests).
    pub async fn dispatch_event(&self, event: &JitWebhookEvent) -> Result<usize, AppError> {
        let channels = sqlx::query_as::<_, WebhookChannelRow>(
            "SELECT * FROM webhook_channels WHERE is_enabled = TRUE",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to load enabled webhook channels: {e}")))?;

        let mut sent = 0usize;
        for ch in channels {
            if let Err(err) = self.send_to_channel(&ch, event).await {
                warn!(channel = %ch.name, provider = %ch.provider, error = %err, "failed to deliver webhook");
            } else {
                sent += 1;
            }
        }
        Ok(sent)
    }

    async fn send_to_channel(
        &self,
        ch: &WebhookChannelRow,
        event: &JitWebhookEvent,
    ) -> Result<(), AppError> {
        let mut url_bytes = self
            .vault
            .open_bytes(
                ch.webhook_dek_id,
                &webhook_url_aad(ch.id),
                &ch.webhook_url_enc,
                &ch.webhook_nonce,
            )
            .await?;
        let url = String::from_utf8(url_bytes.clone()).map_err(|e| {
            url_bytes.zeroize();
            AppError::Crypto(format!("invalid UTF-8 webhook URL: {e}"))
        })?;
        url_bytes.zeroize();

        let signing_secret = match (
            ch.signing_dek_id,
            ch.signing_secret_enc.as_deref(),
            ch.signing_nonce.as_deref(),
        ) {
            (Some(dek_id), Some(ct), Some(nonce)) => {
                let mut sec_bytes = self
                    .vault
                    .open_bytes(dek_id, &webhook_secret_aad(ch.id), ct, nonce)
                    .await?;
                let s = String::from_utf8(sec_bytes.clone()).map_err(|e| {
                    sec_bytes.zeroize();
                    AppError::Crypto(format!("invalid UTF-8 webhook signing secret: {e}"))
                })?;
                sec_bytes.zeroize();
                Some(s)
            }
            _ => None,
        };

        let summary = format!(
            "[Picket JIT] 状态: {} | 申请人: {} | 目标: {}@{} | 动作: {} | 时长: {}分钟 | 理由: {}",
            event.status,
            event.requester,
            event.os_username,
            event.asset_name,
            event.action,
            event.duration_mins,
            event.reason
        );

        let body_value = match ch.provider.as_str() {
            "wecom" => serde_json::json!({
                "msgtype": "markdown",
                "markdown": { "content": summary }
            }),
            "feishu" => {
                let mut payload = serde_json::json!({
                    "msg_type": "text",
                    "content": { "text": summary }
                });
                if let Some(ref secret) = signing_secret {
                    let ts = Utc::now().timestamp();
                    let sign = compute_feishu_sign(ts, secret)?;
                    payload["timestamp"] = serde_json::json!(ts.to_string());
                    payload["sign"] = serde_json::json!(sign);
                }
                payload
            }
            "dingtalk" => serde_json::json!({
                "msgtype": "markdown",
                "markdown": {
                    "title": format!("Picket JIT 审批通知 ({})", event.status),
                    "text": summary
                }
            }),
            _ => serde_json::to_value(event).map_err(|e| {
                AppError::Internal(format!("failed to serialize webhook event: {e}"))
            })?,
        };

        let body_bytes = serde_json::to_vec(&body_value)
            .map_err(|e| AppError::Internal(format!("failed to encode webhook body: {e}")))?;

        let mut req_builder = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .header("x-picket-event", &event.event);

        if let Some(ref secret) = signing_secret {
            let sig = compute_hmac_sha256_hex(secret.as_bytes(), &body_bytes)?;
            req_builder = req_builder.header("x-picket-signature", format!("sha256={sig}"));
        }

        let resp = req_builder
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| AppError::Protocol(format!("webhook HTTP send error: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(AppError::Protocol(format!(
                "webhook endpoint returned HTTP {status}"
            )));
        }
        debug!(channel = %ch.name, provider = %ch.provider, "delivered JIT webhook notification");
        Ok(())
    }
}

/// Compute lowercase hex HMAC-SHA256 digest for generic webhook signature verification.
pub fn compute_hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> Result<String, AppError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| AppError::Crypto(format!("invalid HMAC key: {e}")))?;
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn compute_feishu_sign(timestamp: i64, secret: &str) -> Result<String, AppError> {
    let string_to_sign = format!("{timestamp}\n{secret}");
    let mut mac = HmacSha256::new_from_slice(string_to_sign.as_bytes())
        .map_err(|e| AppError::Crypto(format!("invalid Feishu HMAC key: {e}")))?;
    mac.update(&[]);
    Ok(BASE64.encode(mac.finalize().into_bytes()))
}

fn webhook_url_aad(id: Uuid) -> Vec<u8> {
    format!("picket-webhook:url:{id}").into_bytes()
}

fn webhook_secret_aad(id: Uuid) -> Vec<u8> {
    format!("picket-webhook:secret:{id}").into_bytes()
}

fn row_to_dto(row: WebhookChannelRow) -> WebhookChannelDto {
    WebhookChannelDto {
        id: row.id,
        name: row.name,
        provider: match row.provider.as_str() {
            "wecom" => WebhookProvider::Wecom,
            "feishu" => WebhookProvider::Feishu,
            "dingtalk" => WebhookProvider::Dingtalk,
            _ => WebhookProvider::Generic,
        },
        is_enabled: row.is_enabled,
        has_signing_secret: row.signing_secret_enc.is_some(),
        created_at: row.created_at,
    }
}
