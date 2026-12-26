use chrono::{Datelike, NaiveDate, Utc};
use picket_core::AppError;
use sqlx::PgPool;
use tracing::debug;

const PARTITIONED_TABLES: [&str; 2] = ["session_commands", "audit_events"];

/// Idempotently pre-create monthly RANGE partitions for `session_commands` and `audit_events`
/// covering the current month plus `months_ahead` future months.
pub async fn ensure_upcoming_partitions(pool: &PgPool, months_ahead: u32) -> Result<(), AppError> {
    let today = Utc::now().date_naive();
    let mut year = today.year();
    let mut month = today.month();

    for _ in 0..=months_ahead {
        let (next_year, next_month) = if month == 12 {
            (year + 1, 1)
        } else {
            (year, month + 1)
        };

        let start = NaiveDate::from_ymd_opt(year, month, 1)
            .ok_or_else(|| AppError::Internal("invalid partition start date".into()))?;
        let end = NaiveDate::from_ymd_opt(next_year, next_month, 1)
            .ok_or_else(|| AppError::Internal("invalid partition end date".into()))?;

        for table in PARTITIONED_TABLES {
            let part_name = format!("{table}_{year:04}_{month:02}");
            let sql = format!(
                "CREATE TABLE IF NOT EXISTS {part_name} PARTITION OF {table} \
                 FOR VALUES FROM ('{start} 00:00:00+00') TO ('{end} 00:00:00+00')"
            );
            sqlx::query(&sql).execute(pool).await.map_err(|e| {
                AppError::Storage(format!("failed to ensure partition {part_name}: {e}"))
            })?;
            debug!(partition = %part_name, "ensured monthly PostgreSQL partition");
        }

        year = next_year;
        month = next_month;
    }

    Ok(())
}
