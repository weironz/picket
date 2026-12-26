use chrono::{DateTime, Duration, Utc};
use picket_core::AppError;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

/// Consumed WebSocket connection ticket metadata.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ConsumedTicket {
    pub user_id: Uuid,
    pub asset_id: Uuid,
    pub asset_account_id: Uuid,
    pub client_ip: String,
    pub expires_at: DateTime<Utc>,
}

/// Issued one-time connection ticket returned to the authenticated browser before WSS upgrade.
#[derive(Debug, Clone)]
pub struct IssuedTicket {
    pub raw_ticket: String,
    pub expires_at: DateTime<Utc>,
}

/// Zero-Redis one-time ticket store backed by PostgreSQL `UNLOGGED TABLE connection_tickets`.
#[derive(Debug, Clone)]
pub struct PgTicketStore {
    pool: PgPool,
}

impl PgTicketStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Issue a 32-byte cryptographically random ticket valid for `ttl_secs` (default 30s).
    /// Only its SHA-256 digest is persisted in PostgreSQL.
    pub async fn issue_ticket(
        &self,
        user_id: Uuid,
        asset_id: Uuid,
        asset_account_id: Uuid,
        client_ip: &str,
        ttl_secs: i64,
    ) -> Result<IssuedTicket, AppError> {
        let mut raw_bytes = [0u8; 32];
        rand::fill(&mut raw_bytes);
        let raw_ticket = hex::encode(raw_bytes);
        let ticket_hash = Sha256::digest(raw_ticket.as_bytes()).to_vec();
        let expires_at = Utc::now() + Duration::seconds(ttl_secs.clamp(5, 300));

        sqlx::query(
            "INSERT INTO connection_tickets \
             (ticket_hash, user_id, asset_id, asset_account_id, client_ip, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ticket_hash)
        .bind(user_id)
        .bind(asset_id)
        .bind(asset_account_id)
        .bind(client_ip)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to issue connection ticket: {e}")))?;

        Ok(IssuedTicket {
            raw_ticket,
            expires_at,
        })
    }

    /// Atomically validate and consume a one-time ticket in a single SQL statement.
    /// Concurrent replays are strictly impossible: at most one caller receives `Ok(Some(_))`.
    pub async fn consume_ticket(
        &self,
        raw_ticket: &str,
    ) -> Result<Option<ConsumedTicket>, AppError> {
        let ticket_hash = Sha256::digest(raw_ticket.as_bytes()).to_vec();
        sqlx::query_as::<_, ConsumedTicket>(
            "DELETE FROM connection_tickets \
             WHERE ticket_hash = $1 AND expires_at > NOW() \
             RETURNING user_id, asset_id, asset_account_id, client_ip, expires_at",
        )
        .bind(ticket_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to consume connection ticket: {e}")))
    }

    /// Purge expired unconsumed tickets (called periodically by background maintenance worker).
    pub async fn purge_expired(&self) -> Result<u64, AppError> {
        let res = sqlx::query("DELETE FROM connection_tickets WHERE expires_at <= NOW()")
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to purge expired tickets: {e}")))?;
        Ok(res.rows_affected())
    }
}
