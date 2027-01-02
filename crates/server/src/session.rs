use axum::{
    extract::{FromRequestParts, State},
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::AppState;
use crate::types::internal;

/// A logged-in user. Add `session: Session` to a handler's arguments and the
/// handler only runs for requests with a valid, unexpired bearer token.
pub struct Session {
    pub user_id: Uuid,
    pub token_hash: Vec<u8>,
}

impl FromRequestParts<AppState> for Session {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .and_then(|token| URL_SAFE_NO_PAD.decode(token).ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let token_hash = Sha256::digest(&token).to_vec();

        let user_id: Option<Uuid> = sqlx::query_scalar(
            "Select user_id FROM sessions WHERE token_hash = $1 AND expires_at > now()",
        )
        .bind(&token_hash)
        .fetch_optional(&app.db)
        .await
        .map_err(internal)?;

        match user_id {
            Some(user_id) => Ok(Session {
                user_id,
                token_hash,
            }),
            None => Err(StatusCode::UNAUTHORIZED),
        }
    }
}

pub async fn logout(
    State(app): State<AppState>,
    session: Session,
) -> Result<StatusCode, StatusCode> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&session.token_hash)
        .execute(&app.db)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn create(db: &PgPool, user_id: Uuid) -> Result<String, StatusCode> {
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(db)
        .await
        .map_err(internal)?;
    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '24 hours')").bind(Sha256::digest(token).as_slice()).bind(user_id).execute(db).await.map_err(internal)?;

    Ok(URL_SAFE_NO_PAD.encode(token))
}
