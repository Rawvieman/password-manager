use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, request},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use opaque_ke::{RegistrationRequest, ServerRegistration, ServerSetup};
use serde::{Deserialize, Serialize};
use server::Suite;
use sqlx::PgPool;

#[derive(Clone)]
struct AppState {
    db: PgPool,
    opaque: Arc<ServerSetup<Suite>>,
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Email(String);

impl TryFrom<String> for Email {
    type Error = &'static str;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let s = s.to_lowercase();
        if s.is_empty() || s.len() > 254 {
            return Err("email must be 1 to 254 bytes");
        }
        Ok(Email(s))
    }
}

/// Bytes sent as base64url without padding, the format @serenity-kit/opaque uses.
#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Base64(Vec<u8>);

impl TryFrom<String> for Base64 {
    type Error = base64::DecodeError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        URL_SAFE_NO_PAD.decode(s).map(Base64)
    }
}

#[derive(Deserialize)]
struct PreLoginRequest {
    email: Email,
}

#[derive(Serialize, Default, sqlx::FromRow)]
struct PreLoginResponse {
    vk_epoch: i32,
    recovery_epoch: i32,
}

async fn pre_login(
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
        eprintln!("prelogin: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(row.unwrap_or_default()))
}

#[derive(Deserialize)]
struct RegisterStartRequest {
    email: Email,
    registration_request: Base64,
}

#[derive(Serialize)]
struct RegisterStartResponse {
    registration_response: String,
}

async fn register_start(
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("DATABASE_URL").map_err(
        |_| "DATABASE_URL is not set: copy .env.example to .env and run with `just dev`",
    )?;
    let setup =
        std::env::var("OPAQUE_SERVER_SETUP").map_err(|_| "OPAQUE_SERVER_SETUP is not set")?;
    let setup = ServerSetup::<Suite>::deserialize(&URL_SAFE_NO_PAD.decode(setup)?)?;
    let db = PgPool::connect(&url).await?;

    let app = Router::new()
        .route("/health", get(async || -> &'static str { "ok" }))
        .route("/pre-login", post(pre_login))
        .route("/register/start", post(register_start))
        .with_state(AppState {
            db,
            opaque: Arc::new(setup),
        });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
