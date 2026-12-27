use axum::{
    extract::{FromRequestParts, State},
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::types::internal;

/// A logged-in user. Add `session: Session` to a handler's arguments and the
/// handler only runs for requests with a valid, unexpired bearer token.
pub struct Session {
    #[expect(dead_code, reason = "read by the items endpoints in step 3")]
    pub user_id: Uuid,
    token_hash: Vec<u8>,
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
