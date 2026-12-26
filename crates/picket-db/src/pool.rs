use std::time::Duration;

use picket_core::AppError;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Connect to PostgreSQL and configure production connection pool defaults.
pub async fn connect_pool(database_url: &str) -> Result<PgPool, AppError> {
    PgPoolOptions::new()
        .max_connections(32)
        .min_connections(2)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(300))
        .connect(database_url)
        .await
        .map_err(|e| AppError::Storage(format!("failed to connect to PostgreSQL: {e}")))
}

/// Run embedded SQLx migrations idempotently and pre-create upcoming monthly audit partitions.
pub async fn run_migrations(pool: &PgPool) -> Result<(), AppError> {
    MIGRATOR
        .run(pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to run database migrations: {e}")))?;

    crate::partition_mgr::ensure_upcoming_partitions(pool, 3).await?;
    Ok(())
}

/// Verify PostgreSQL connectivity.
pub async fn ping(pool: &PgPool) -> Result<(), AppError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool)
        .await
        .map(|_| ())
        .map_err(|e| AppError::Storage(format!("PostgreSQL healthcheck failed: {e}")))
}
