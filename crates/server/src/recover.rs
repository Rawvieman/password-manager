use axum::{Json, extract::State, http::StatusCode};
use opaque_ke::{RegistrationUpload, ServerRegistration};
use serde::{Deserialize, Serialize};
use server::Suite;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::AppState;
use crate::types::{ApiError, Base64, Email, internal};

/// Requests per email per hour; a recovery is two (start and finish), so this allows 5.
const PER_HOUR: i64 = 10;

/// Counts the request, or refuses it once the email has used up the hour.
async fn limit(db: &PgPool, email: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM recover_attempts WHERE created_at < now() - interval '1 hour'")
        .execute(db)
        .await
        .map_err(internal)?;

    let mut tx = db.begin().await.map_err(internal)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('recover:' || $1))")
        .bind(email)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    let (count, oldest): (i64, f64) = sqlx::query_as(
        "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::float8
         FROM recover_attempts
         WHERE email = $1 AND created_at > now() - interval '1 hour'",
    )
    .bind(email)
    .fetch_one(&mut *tx)
    .await
    .map_err(internal)?;
    if count >= PER_HOUR {
        return Err(ApiError::RetryAfter(
            (3600.0 - oldest).ceil().max(1.0) as u64
        ));
    }
    sqlx::query("INSERT INTO recover_attempts (email) VALUES ($1)")
        .bind(email)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(())
}

/// SHA-256(token) against the stored hash, taking the same time wherever they differ.
fn token_matches(token: &[u8], stored: &[u8]) -> bool {
    let hash = Sha256::digest(token);
    hash.len() == stored.len()
        && hash
            .iter()
            .zip(stored)
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            == 0
}

#[derive(Deserialize)]
pub struct StartRequest {
    email: Email,
    recovery_token: Base64,
}

#[derive(Serialize)]
pub struct StartResponse {
    user_id: Uuid,
}

/// Step 1: the 24 words check out. Returns user_id, which the new wrapped_vk is bound to.
pub async fn start(
    State(app): State<AppState>,
    Json(req): Json<StartRequest>,
) -> Result<Json<StartResponse>, ApiError> {
    limit(&app.db, &req.email.0).await?;
    let user: Option<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT user_id, recovery_hash FROM users WHERE email = $1")
            .bind(&req.email.0)
            .fetch_optional(&app.db)
            .await
            .map_err(internal)?;
    match user {
        Some((user_id, hash)) if token_matches(&req.recovery_token.0, &hash) => {
            Ok(Json(StartResponse { user_id }))
        }
        // an unknown email and wrong words look the same
        _ => Err(StatusCode::UNAUTHORIZED.into()),
    }
}

#[derive(Deserialize)]
pub struct FinishRequest {
    email: Email,
    recovery_token: Base64,
    opaque_record: Base64,
    wrapped_vk: Base64,
    recovery_hash_next: Base64,
}

/// Step 2: a new password. Replaces the OPAQUE record and wrapped_vk, moves the recovery token on
/// so the one just sent is dead, and signs every browser out.
pub async fn finish(
    State(app): State<AppState>,
    Json(req): Json<FinishRequest>,
) -> Result<StatusCode, ApiError> {
    if req.wrapped_vk.0.len() != 72 || req.recovery_hash_next.0.len() != 32 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY.into());
    }
    let upload = RegistrationUpload::<Suite>::deserialize(&req.opaque_record.0)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let record = ServerRegistration::finish(upload).serialize();
    limit(&app.db, &req.email.0).await?;

    let mut tx = app.db.begin().await.map_err(internal)?;
    // FOR UPDATE: a second finish with the same token waits here, then sees the new hash and fails
    let user: Option<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT user_id, recovery_hash FROM users WHERE email = $1 FOR UPDATE")
            .bind(&req.email.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
    let user_id = match user {
        Some((user_id, hash)) if token_matches(&req.recovery_token.0, &hash) => user_id,
        _ => return Err(StatusCode::UNAUTHORIZED.into()),
    };

    sqlx::query(
        "UPDATE users SET opaque_record = $2, wrapped_vk = $3, recovery_hash = $4,
                          recovery_epoch = recovery_epoch + 1
         WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(record.as_slice())
    .bind(&req.wrapped_vk.0)
    .bind(&req.recovery_hash_next.0)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM device_keys WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;

    println!("recovery: user {user_id} reset the master password");
    Ok(StatusCode::NO_CONTENT)
}
