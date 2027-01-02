use axum::{Json, extract::State, http::StatusCode};
use opaque_ke::{RegistrationUpload, ServerRegistration};
use serde::Deserialize;
use server::Suite;
use uuid::Uuid;

use crate::AppState;
use crate::login;
use crate::session::Session;
use crate::types::{Base64, internal};

#[derive(Deserialize)]
pub struct ChangeRequest {
    login_id: Uuid,
    ke3: Base64,
    opaque_record: Base64,
    wrapped_vk: Base64,
}

/// Master password change (spec 4.8). Needs the session and a fresh OPAQUE login with the
/// current password, so a stolen session token alone can't take over the account.
pub async fn change(
    State(app): State<AppState>,
    session: Session,
    Json(req): Json<ChangeRequest>,
) -> Result<StatusCode, StatusCode> {
    if req.wrapped_vk.0.len() != 72 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let upload = RegistrationUpload::<Suite>::deserialize(&req.opaque_record.0)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let record = ServerRegistration::finish(upload).serialize();

    let user_id = login::verify(&app.db, req.login_id, &req.ke3.0).await?;
    if user_id != session.user_id {
        return Err(StatusCode::FORBIDDEN);
    }

    let mut tx = app.db.begin().await.map_err(internal)?;
    sqlx::query("UPDATE users SET opaque_record = $2, wrapped_vk = $3 WHERE user_id = $1")
        .bind(user_id)
        .bind(record.as_slice())
        .bind(&req.wrapped_vk.0)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    // every other browser signs in again, with the new password
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user_id)
        .bind(&session.token_hash)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    // and no browser stays unlocked on the old password; this one enrolls again
    sqlx::query("DELETE FROM device_keys WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;

    Ok(StatusCode::NO_CONTENT)
}
