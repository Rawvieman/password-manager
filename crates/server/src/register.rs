use axum::{Json, extract::State, http::StatusCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration};
use serde::{Deserialize, Serialize};
use server::Suite;
use uuid::Uuid;

use crate::AppState;
use crate::types::{Base64, Email};

#[derive(Deserialize)]
pub struct RegisterStartRequest {
    email: Email,
    registration_request: Base64,
}

#[derive(Serialize)]
pub struct RegisterStartResponse {
    registration_response: String,
}

pub async fn register_start(
    State(app): State<AppState>,
    Json(req): Json<RegisterStartRequest>,
) -> Result<Json<RegisterStartResponse>, StatusCode> {
    let request = RegistrationRequest::<Suite>::deserialize(&req.registration_request.0)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let result = ServerRegistration::start(&app.opaque, request, req.email.0.as_bytes())
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(RegisterStartResponse {
        registration_response: URL_SAFE_NO_PAD.encode(result.message.serialize()),
    }))
}

#[derive(Deserialize)]
pub struct RegisterFinishRequest {
    user_id: Uuid,
    email: Email,
    opaque_record: Base64,
    wrapped_vk: Base64,
    recovery_hash: Base64,
}

pub async fn register_finish(
    State(app): State<AppState>,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<StatusCode, StatusCode> {
    if req.wrapped_vk.0.len() != 72 || req.recovery_hash.0.len() != 32 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }

    let upload = RegistrationUpload::<Suite>::deserialize(&req.opaque_record.0)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let record = ServerRegistration::finish(upload).serialize();

    sqlx::query("INSERT INTO users (user_id, email, opaque_record, wrapped_vk, recovery_hash) values ($1, $2, $3, $4, $5)").bind(req.user_id).bind(&req.email.0).bind(record.as_slice()).bind(&req.wrapped_vk.0).bind(&req.recovery_hash.0).execute(&app.db).await.map_err(|e| {
        if e.as_database_error().is_some_and(|d| d.is_unique_violation()) {
            return StatusCode::CONFLICT;
        }
        eprintln!("register/finish: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(StatusCode::CREATED)
}
