use axum::{Json, extract::State, http::StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, ServerLogin, ServerLoginParameters,
    ServerRegistration,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use server::Suite;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::throttle;
use crate::types::{ApiError, Base64, Email, internal};

#[derive(Deserialize)]
pub struct PreLoginRequest {
    email: Email,
}

#[derive(Serialize, Default, sqlx::FromRow)]
pub struct PreLoginResponse {
    vk_epoch: i32,
    recovery_epoch: i32,
}

pub async fn pre_login(
    State(app): State<AppState>,
    Json(req): Json<PreLoginRequest>,
) -> Result<Json<PreLoginResponse>, StatusCode> {
    let row = sqlx::query_as::<_, PreLoginResponse>(
        "SELECT vk_epoch, recovery_epoch FROM users where email = $1",
    )
    .bind(&req.email.0)
    .fetch_optional(&app.db)
    .await
    .map_err(|e| {
        eprintln!("pre-login: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(row.unwrap_or_default()))
}

#[derive(Deserialize)]
pub struct LoginStartRequest {
    email: Email,
    ke1: Base64,
}

#[derive(Serialize)]
pub struct LoginStartResponse {
    login_id: Uuid,
    ke2: String,
}

pub async fn login_start(
    State(app): State<AppState>,
    Json(req): Json<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, ApiError> {
    let ke1 = CredentialRequest::<Suite>::deserialize(&req.ke1.0)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;

    throttle::check(&app.db, &req.email.0).await?;

    let user: Option<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT user_id, opaque_record FROM users where email = $1")
            .bind(&req.email.0)
            .fetch_optional(&app.db)
            .await
            .map_err(internal)?;

    let (user_id, record) = match user {
        Some((id, bytes)) => {
            let record = ServerRegistration::<Suite>::deserialize(&bytes).map_err(internal)?;
            (Some(id), Some(record))
        }
        None => (None, None),
    };

    let result = ServerLogin::start(
        &mut OsRng,
        &app.opaque,
        record,
        ke1,
        req.email.0.as_bytes(),
        ServerLoginParameters::default(),
    )
    .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;

    sqlx::query("DELETE FROM login_attempts where created_at < now() - interval '60 seconds'")
        .execute(&app.db)
        .await
        .map_err(internal)?;

    let login_id: Uuid = sqlx::query_scalar(
        "INSERT INTO login_attempts (user_id, state) VALUES ($1, $2) RETURNING login_id",
    )
    .bind(user_id)
    .bind(result.state.serialize().as_slice())
    .fetch_one(&app.db)
    .await
    .map_err(internal)?;

    Ok(Json(LoginStartResponse {
        login_id,
        ke2: URL_SAFE_NO_PAD.encode(result.message.serialize()),
    }))
}

#[derive(Deserialize)]
pub struct LoginFinishRequest {
    login_id: Uuid,
    ke3: Base64,
}

#[derive(Serialize)]
pub struct LoginFinishResponse {
    session_token: String,
    user_id: Uuid,
    wrapped_vk: String,
    vk_epoch: i32,
}

pub async fn login_finish(
    State(app): State<AppState>,
    Json(req): Json<LoginFinishRequest>,
) -> Result<Json<LoginFinishResponse>, StatusCode> {
    let attempt: Option<(Option<Uuid>, Vec<u8>)> = sqlx::query_as("DELETE FROM login_attempts WHERE login_id = $1 AND created_at > now() - interval '60 seconds' RETURNING user_id, state").bind(req.login_id).fetch_optional(&app.db).await.map_err(internal)?;

    let Some((Some(user_id), state)) = attempt else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    let state = ServerLogin::<Suite>::deserialize(&state).map_err(internal)?;
    let ke3 = CredentialFinalization::<Suite>::deserialize(&req.ke3.0)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    state
        .finish(ke3, ServerLoginParameters::default())
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&app.db)
        .await
        .map_err(internal)?;

    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '24 hours')").bind(Sha256::digest(token).as_slice()).bind(user_id).execute(&app.db).await.map_err(internal)?;

    let (wrapped_vk, vk_epoch): (Vec<u8>, i32) =
        sqlx::query_as("SELECT wrapped_vk, vk_epoch FROM users WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&app.db)
            .await
            .map_err(internal)?;

    Ok(Json(LoginFinishResponse {
        session_token: URL_SAFE_NO_PAD.encode(token),
        user_id,
        wrapped_vk: URL_SAFE_NO_PAD.encode(wrapped_vk),
        vk_epoch,
    }))
}
