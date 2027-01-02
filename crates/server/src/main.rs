use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use opaque_ke::ServerSetup;
use server::Suite;
use sqlx::PgPool;
use std::sync::Arc;

mod device_keys;
mod devices;
mod items;
mod login;
mod pair;
mod password;
mod recover;
mod register;
mod rotate;
mod session;
mod throttle;
mod types;

#[derive(Clone)]
struct AppState {
    db: PgPool,
    opaque: Arc<ServerSetup<Suite>>,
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
        .route("/pre-login", post(login::pre_login))
        .route("/register/start", post(register::register_start))
        .route("/register/finish", post(register::register_finish))
        .route("/login/start", post(login::login_start))
        .route("/login/finish", post(login::login_finish))
        .route("/logout", post(session::logout))
        .route("/items", get(items::pull))
        .route("/items/{item_id}", put(items::push))
        .route("/device-keys", post(device_keys::enroll))
        .route("/device-keys/open", post(device_keys::open))
        .route("/device-keys/forget", post(device_keys::forget))
        .route("/devices", get(devices::list))
        .route("/devices/{device_id}", delete(devices::sign_out))
        .route("/pair/start", post(pair::start))
        .route("/pair/pending", get(pair::pending))
        .route("/pair/{pair_id}", get(pair::poll))
        .route("/pair/{pair_id}/nonce", post(pair::nonce))
        .route("/pair/{pair_id}/reveal", post(pair::reveal))
        .route("/pair/{pair_id}/deliver", post(pair::deliver))
        .route("/pair/{pair_id}/cancel", post(pair::cancel))
        .route("/password", post(password::change))
        .route("/recover/start", post(recover::start))
        .route("/recover/finish", post(recover::finish))
        .route(
            "/rotate",
            post(rotate::rotate).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .with_state(AppState {
            db,
            opaque: Arc::new(setup),
        });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
