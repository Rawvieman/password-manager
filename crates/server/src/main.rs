use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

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
    State(db): State<PgPool>,
    Json(req): Json<PreLoginRequest>,
) -> Result<Json<PreLoginResponse>, StatusCode> {
    let row = sqlx::query_as::<_, PreLoginResponse>(
        "SELECT vk_epoch, recovery_epoch FROM users where email = $1",
    )
    .bind(&req.email.0)
    .fetch_optional(&db)
    .await
    .map_err(|e| {
        eprintln!("prelogin: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(row.unwrap_or_default()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("DATABASE_URL").map_err(
        |_| "DATABASE_URL is not set: copy .env.example to .env and run with `just dev`",
    )?;
    let db = PgPool::connect(&url).await?;

    let app = Router::new()
        .route("/health", get(async || -> &'static str { "ok" }))
        .route("/pre-login", post(pre_login))
        .with_state(db);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
