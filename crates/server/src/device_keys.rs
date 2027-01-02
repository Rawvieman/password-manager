use axum::{Json, extract::State, http::StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::session::{self, Session};
use crate::types::{Base64, internal};

/// A device key unused for this many days is deleted; that browser needs the password again.
const UNUSED_DAYS: i32 = 30;

#[derive(Deserialize)]
pub struct EnrollRequest {
    token: Base64,
    key: Base64,
}

/// Stores the server half of a browser's "stay unlocked". Needs a session: only an unlocked browser can enroll.
pub async fn enroll(
    State(app): State<AppState>,
    session: Session,
    Json(req): Json<EnrollRequest>,
) -> Result<StatusCode, StatusCode> {
    if req.token.0.len() != 32 || req.key.0.len() != 32 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }

    sqlx::query("DELETE FROM device_keys WHERE last_used < now() - make_interval(days => $1)")
        .bind(UNUSED_DAYS)
        .execute(&app.db)
        .await
        .map_err(internal)?;

    // the key belongs to the device this session is for
    sqlx::query(
        "INSERT INTO device_keys (token_hash, user_id, key, device_id, device_name)
         SELECT $1, user_id, $2, device_id, device_name FROM sessions WHERE token_hash = $3",
    )
    .bind(Sha256::digest(&req.token.0).as_slice())
    .bind(&req.key.0)
    .bind(&session.token_hash)
    .execute(&app.db)
    .await
    .map_err(internal)?;

    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub struct TokenRequest {
    token: Base64,
}

#[derive(Serialize)]
pub struct OpenResponse {
    key: String,
    session_token: String,
    user_id: Uuid,
}

/// After a browser restart: hands back the key and a fresh session. The token is 32 random
/// bytes, so there's nothing to guess and no throttle.
pub async fn open(
    State(app): State<AppState>,
    Json(req): Json<TokenRequest>,
) -> Result<Json<OpenResponse>, StatusCode> {
    let row: Option<(Uuid, Vec<u8>, Uuid, String)> = sqlx::query_as(
        "UPDATE device_keys SET last_used = now() WHERE token_hash = $1 AND last_used > now() - make_interval(days => $2)
         RETURNING user_id, key, device_id, device_name",
    ).bind(Sha256::digest(&req.token.0).as_slice()).bind(UNUSED_DAYS).fetch_optional(&app.db).await.map_err(internal)?;

    let Some((user_id, key, device_id, device_name)) = row else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    let device = session::Device {
        device_id,
        device_name,
    };
    let session_token = session::create(&app.db, user_id, &device).await?;
    Ok(Json(OpenResponse {
        key: URL_SAFE_NO_PAD.encode(key),
        session_token,
        user_id,
    }))
}

/// Locking, or turning the setting off: the browser's saved copy can't be opened any more.
pub async fn forget(
    State(app): State<AppState>,
    Json(req): Json<TokenRequest>,
) -> Result<StatusCode, StatusCode> {
    sqlx::query("DELETE FROM device_keys WHERE token_hash = $1")
        .bind(Sha256::digest(&req.token.0).as_slice())
        .execute(&app.db)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}
