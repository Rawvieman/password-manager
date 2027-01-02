use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::session::Session;
use crate::types::{ApiError, Base64, Email, internal};

/// /pair/start requests allowed per email per hour, known or not.
const STARTS_PER_HOUR: i64 = 5;

fn b64(bytes: &Vec<u8>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A column that stays NULL until a later step fills it in.
type Later = Option<Vec<u8>>;

/// Every field has a fixed size; anything else is rejected before it reaches the database.
fn len(field: &Base64, size: usize) -> Result<(), StatusCode> {
    if field.0.len() == size {
        Ok(())
    } else {
        Err(StatusCode::UNPROCESSABLE_ENTITY)
    }
}

/// Each step is one UPDATE that only matches a row in the right state: 0 rows means the
/// step came out of order, twice, too late, or from someone else.
fn one_row(done: sqlx::postgres::PgQueryResult) -> Result<StatusCode, StatusCode> {
    if done.rows_affected() == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::CONFLICT)
    }
}

#[derive(Deserialize)]
pub struct StartRequest {
    email: Email,
    commit: Base64,
}

#[derive(Serialize)]
pub struct StartResponse {
    pair_id: Uuid,
}

/// N commits to its key and nonce. An unknown email gets a pairing too, which nobody can answer.
pub async fn start(
    State(app): State<AppState>,
    Json(req): Json<StartRequest>,
) -> Result<Json<StartResponse>, ApiError> {
    len(&req.commit, 32)?;
    let email = req.email.0;

    sqlx::query("DELETE FROM pairings WHERE created_at < now() - interval '10 minutes'")
        .execute(&app.db)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM pair_starts WHERE created_at < now() - interval '1 hour'")
        .execute(&app.db)
        .await
        .map_err(internal)?;

    let mut tx = app.db.begin().await.map_err(internal)?;
    // one start at a time per email, so two at once can't both pass the count
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('pair:' || $1))")
        .bind(&email)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;

    let (count, oldest): (i64, f64) = sqlx::query_as(
        "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::float8
         FROM pair_starts
         WHERE email = $1 AND created_at > now() - interval '1 hour'",
    )
    .bind(&email)
    .fetch_one(&mut *tx)
    .await
    .map_err(internal)?;
    if count >= STARTS_PER_HOUR {
        // try again once the oldest start is an hour old
        return Err(ApiError::RetryAfter(
            (3600.0 - oldest).ceil().max(1.0) as u64
        ));
    }

    sqlx::query("INSERT INTO pair_starts (email) VALUES ($1)")
        .bind(&email)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    let pair_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pairings (user_id, commit)
         VALUES ((SELECT user_id FROM users WHERE email = $1), $2)
         RETURNING pair_id",
    )
    .bind(&email)
    .bind(&req.commit.0)
    .fetch_one(&mut *tx)
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;

    Ok(Json(StartResponse { pair_id }))
}

#[derive(Serialize)]
pub struct PollResponse {
    n_o: Option<String>,
    ct: Option<String>,
    #[serde(rename = "box")] // `box` is a Rust keyword
    sealed: Option<String>,
}

/// N polls with just the pair_id. Once O has delivered, this hands over the result once and deletes the row.
pub async fn poll(
    State(app): State<AppState>,
    Path(pair_id): Path<Uuid>,
) -> Result<Json<PollResponse>, StatusCode> {
    let delivered: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "DELETE FROM pairings WHERE pair_id = $1 AND sealed IS NOT NULL RETURNING n_o, ct, sealed",
    )
    .bind(pair_id)
    .fetch_optional(&app.db)
    .await
    .map_err(internal)?;
    if let Some((n_o, ct, sealed)) = delivered {
        return Ok(Json(PollResponse {
            n_o: Some(b64(&n_o)),
            ct: Some(b64(&ct)),
            sealed: Some(b64(&sealed)),
        }));
    }

    let waiting: Option<Later> = sqlx::query_scalar(
        "SELECT n_o FROM pairings WHERE pair_id = $1 AND created_at > now() - interval '10 minutes'",
    )
    .bind(pair_id)
    .fetch_optional(&app.db)
    .await
    .map_err(internal)?;
    // no row: cancelled, expired or never existed
    let n_o = waiting.ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(PollResponse {
        n_o: n_o.as_ref().map(b64),
        ct: None,
        sealed: None,
    }))
}

#[derive(Deserialize)]
pub struct RevealRequest {
    pk: Base64,
    n_n: Base64,
}

/// N shows its key and nonce, only after O's nonce is in.
pub async fn reveal(
    State(app): State<AppState>,
    Path(pair_id): Path<Uuid>,
    Json(req): Json<RevealRequest>,
) -> Result<StatusCode, StatusCode> {
    len(&req.pk, 1216)?;
    len(&req.n_n, 32)?;
    let done = sqlx::query(
        "UPDATE pairings SET pk = $2, n_n = $3
         WHERE pair_id = $1 AND n_o IS NOT NULL AND pk IS NULL
           AND created_at > now() - interval '10 minutes'",
    )
    .bind(pair_id)
    .bind(&req.pk.0)
    .bind(&req.n_n.0)
    .execute(&app.db)
    .await
    .map_err(internal)?;
    one_row(done)
}

#[derive(Serialize)]
pub struct Pending {
    pair_id: Uuid,
    commit: String,
    n_o: Option<String>,
    pk: Option<String>,
    n_n: Option<String>,
}

/// O's popup asks whether a new browser is waiting for this user. `null` when none is.
pub async fn pending(
    State(app): State<AppState>,
    session: Session,
) -> Result<Json<Option<Pending>>, StatusCode> {
    let row: Option<(Uuid, Vec<u8>, Later, Later, Later)> = sqlx::query_as(
        "SELECT pair_id, commit, n_o, pk, n_n FROM pairings
         WHERE user_id = $1 AND sealed IS NULL AND created_at > now() - interval '10 minutes'
         ORDER BY created_at LIMIT 1",
    )
    .bind(session.user_id)
    .fetch_optional(&app.db)
    .await
    .map_err(internal)?;

    Ok(Json(row.map(|(pair_id, commit, n_o, pk, n_n)| Pending {
        pair_id,
        commit: b64(&commit),
        n_o: n_o.as_ref().map(b64),
        pk: pk.as_ref().map(b64),
        n_n: n_n.as_ref().map(b64),
    })))
}

#[derive(Deserialize)]
pub struct NonceRequest {
    n_o: Base64,
}

/// O picks its nonce before it has seen N's key: that's what makes the code binding.
pub async fn nonce(
    State(app): State<AppState>,
    session: Session,
    Path(pair_id): Path<Uuid>,
    Json(req): Json<NonceRequest>,
) -> Result<StatusCode, StatusCode> {
    len(&req.n_o, 32)?;
    let done = sqlx::query(
        "UPDATE pairings SET n_o = $3
         WHERE pair_id = $1 AND user_id = $2 AND n_o IS NULL
           AND created_at > now() - interval '10 minutes'",
    )
    .bind(pair_id)
    .bind(session.user_id)
    .bind(&req.n_o.0)
    .execute(&app.db)
    .await
    .map_err(internal)?;
    one_row(done)
}

#[derive(Deserialize)]
pub struct DeliverRequest {
    ct: Base64,
    #[serde(rename = "box")]
    sealed: Base64,
}

/// After the typed code matched, O hands over account_secret sealed to N's key.
pub async fn deliver(
    State(app): State<AppState>,
    session: Session,
    Path(pair_id): Path<Uuid>,
    Json(req): Json<DeliverRequest>,
) -> Result<StatusCode, StatusCode> {
    len(&req.ct, 1120)?;
    if req.sealed.0.len() > 128 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let done = sqlx::query(
        "UPDATE pairings SET ct = $3, sealed = $4
         WHERE pair_id = $1 AND user_id = $2 AND pk IS NOT NULL AND sealed IS NULL
           AND created_at > now() - interval '10 minutes'",
    )
    .bind(pair_id)
    .bind(session.user_id)
    .bind(&req.ct.0)
    .bind(&req.sealed.0)
    .execute(&app.db)
    .await
    .map_err(internal)?;
    one_row(done)
}

/// A wrong code, or Not me. N's next poll gets 404.
pub async fn cancel(
    State(app): State<AppState>,
    session: Session,
    Path(pair_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    sqlx::query("DELETE FROM pairings WHERE pair_id = $1 AND user_id = $2")
        .bind(pair_id)
        .bind(session.user_id)
        .execute(&app.db)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}
