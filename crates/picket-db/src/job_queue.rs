use chrono::{DateTime, Utc};
use picket_core::{AppError, new_id_v7};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BackgroundJob {
    pub id: Uuid,
    pub job_type: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub run_at: DateTime<Utc>,
    pub attempts: i32,
    pub max_attempts: i32,
}

/// Zero-Redis transactional background job queue using `FOR UPDATE SKIP LOCKED`.
#[derive(Debug, Clone)]
pub struct PgJobQueue {
    pool: PgPool,
    worker_id: String,
}

impl PgJobQueue {
    #[must_use]
    pub fn new(pool: PgPool, worker_id: String) -> Self {
        Self { pool, worker_id }
    }

    pub async fn enqueue(
        &self,
        job_type: &str,
        payload: serde_json::Value,
        run_at: Option<DateTime<Utc>>,
    ) -> Result<Uuid, AppError> {
        let id = new_id_v7();
        let scheduled = run_at.unwrap_or_else(Utc::now);
        sqlx::query(
            "INSERT INTO background_jobs (id, job_type, payload, status, run_at) \
             VALUES ($1, $2, $3, 'pending', $4)",
        )
        .bind(id)
        .bind(job_type)
        .bind(payload)
        .bind(scheduled)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to enqueue background job: {e}")))?;
        Ok(id)
    }

    /// Atomically claim the next ready job without blocking other workers.
    pub async fn claim_next(&self) -> Result<Option<BackgroundJob>, AppError> {
        sqlx::query_as::<_, BackgroundJob>(
            "WITH next_job AS ( \
                 SELECT id FROM background_jobs \
                 WHERE status = 'pending' AND run_at <= NOW() \
                 ORDER BY run_at ASC \
                 FOR UPDATE SKIP LOCKED \
                 LIMIT 1 \
             ) \
             UPDATE background_jobs j \
             SET status = 'running', \
                 attempts = j.attempts + 1, \
                 locked_by = $1, \
                 locked_at = NOW() \
             FROM next_job \
             WHERE j.id = next_job.id \
             RETURNING j.id, j.job_type, j.payload, j.status, j.run_at, j.attempts, j.max_attempts",
        )
        .bind(&self.worker_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to claim background job: {e}")))
    }

    pub async fn mark_completed(&self, job_id: Uuid) -> Result<(), AppError> {
        sqlx::query("UPDATE background_jobs SET status = 'completed' WHERE id = $1")
            .bind(job_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to mark job completed: {e}")))?;
        Ok(())
    }

    pub async fn mark_failed(&self, job_id: Uuid, err: &str) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE background_jobs \
             SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END, \
                 run_at = NOW() + INTERVAL '30 seconds', \
                 last_error = $2 \
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(err)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to mark job failed: {e}")))?;
        Ok(())
    }

    /// Acquire a session-scoped PostgreSQL advisory lock for cluster-unique scheduled maintenance.
    pub async fn try_advisory_lock(&self, lock_key: i64) -> Result<bool, AppError> {
        sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
            .bind(lock_key)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to acquire advisory lock: {e}")))
    }
}
