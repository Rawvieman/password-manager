use crate::types::{ApiError, internal};
use sqlx::PgPool;

/// login/start requests allowed per email in 15 minutes before delays start.
const FREE_ATTEMPTS: i64 = 10;
/// The delay doubles with every attempt past the free ones, up to this.
const MAX_DELAY_SECS: f64 = 300.0;

pub async fn check(db: &PgPool, email: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM ke1_attempts WHERE created_at < now() - interval '15 minutes'")
        .execute(db)
        .await
        .map_err(internal)?;

    let mut tx = db.begin().await.map_err(internal)?;

    // One check at a time per email, until the transaction ends, so two requests
    // arriving together can't both read the same count.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(email)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;

    let (count, since_last): (i64, f64) = sqlx::query_as(
        "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM now() - max(created_at)), 0)::float8
         FROM ke1_attempts
         WHERE email = $1 AND created_at > now() - interval '15 minutes'",
    )
    .bind(email)
    .fetch_one(&mut *tx)
    .await
    .map_err(internal)?;

    if count >= FREE_ATTEMPTS {
        let delay = 2f64
            .powi((count - FREE_ATTEMPTS) as i32)
            .min(MAX_DELAY_SECS);
        if since_last < delay {
            return Err(ApiError::RetryAfter((delay - since_last).ceil() as u64));
        }
    }

    sqlx::query("INSERT INTO ke1_attempts (email) VALUES ($1)")
        .bind(email)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(())
}
