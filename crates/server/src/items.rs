use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::session::Session;
use crate::types::{Base64, internal};

/// blobs up to 8 KiB, vaults up to 5,000 items (trash included).
pub const MAX_BLOB_BYTES: usize = 8 * 1024;
pub const MAX_ITEMS: i64 = 5_000;
/// The smallest possible blob: a 24-byte nonce and a 16-byte tag around nothing.
pub const MIN_BLOB_BYTES: usize = 24 + 16;

#[derive(Deserialize)]
pub struct PullQuery {
    #[serde(default)]
    since: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct PulledItem {
    item_id: Uuid,
    version: i64,
    #[serde(serialize_with = "as_base64")]
    blob: Vec<u8>,
    deleted: bool,
    server_seq: i64,
}

fn as_base64<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
}

pub async fn pull(
    State(app): State<AppState>,
    session: Session,
    Query(query): Query<PullQuery>,
) -> Result<Json<Vec<PulledItem>>, StatusCode> {
    sqlx::query(
        "DELETE FROM items WHERE user_id = $1 AND deleted AND updated_at < now() - interval '90 days'",
    )
    .bind(session.user_id)
    .execute(&app.db)
    .await
    .map_err(internal)?;

    let items = sqlx::query_as::<_, PulledItem>(
        "SELECT item_id, version, blob, deleted, server_seq FROM items WHERE user_id = $1 AND server_seq > $2 ORDER BY server_seq"
    ).bind(session.user_id)
    .bind(query.since)
    .fetch_all(&app.db)
    .await.map_err(internal)?;

    Ok(Json(items))
}

#[derive(Deserialize)]
pub struct PushRequest {
    version: i64,
    blob: Base64,
    deleted: bool,
}

#[derive(Serialize)]
pub struct Current {
    version: i64,
    blob: Option<String>,
}

pub async fn push(
    State(app): State<AppState>,
    session: Session,
    Path(item_id): Path<Uuid>,
    Json(req): Json<PushRequest>,
) -> Result<StatusCode, Response> {
    let blob = req.blob.0;
    if req.version < 1 || !(MIN_BLOB_BYTES..=MAX_BLOB_BYTES).contains(&blob.len()) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY.into_response());
    }
    let fail = |e: sqlx::Error| internal(e).into_response();

    let mut tx = app.db.begin().await.map_err(fail)?;

    // Bumping the user's counter locks their row, so this user's writes run one
    // at a time: the version check below can't race another push.
    let seq: i64 = sqlx::query_scalar(
        "UPDATE users SET server_seq = server_seq + 1 WHERE user_id = $1 RETURNING server_seq",
    )
    .bind(session.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(fail)?;

    let stored: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, blob FROM items WHERE user_id = $1 AND item_id = $2")
            .bind(session.user_id)
            .bind(item_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(fail)?;

    let expected = stored.as_ref().map_or(1, |(version, _)| version + 1);
    if req.version != expected {
        let current = match stored {
            Some((version, blob)) => Current {
                version,
                blob: Some(URL_SAFE_NO_PAD.encode(blob)),
            },
            None => Current {
                version: 0,
                blob: None,
            },
        };

        return Err((StatusCode::CONFLICT, Json(current)).into_response());
    }

    if stored.is_none() {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM items WHERE user_id = $1")
            .bind(session.user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(fail)?;

        if count >= MAX_ITEMS {
            return Err(StatusCode::FORBIDDEN.into_response());
        }
    }

    sqlx::query(
        "INSERT INTO items (user_id, item_id, version, blob, deleted, server_seq)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id, item_id) DO UPDATE SET
             version = EXCLUDED.version, blob = EXCLUDED.blob, deleted = EXCLUDED.deleted,
             server_seq = EXCLUDED.server_seq, updated_at = now()",
    )
    .bind(session.user_id)
    .bind(item_id)
    .bind(req.version)
    .bind(&blob)
    .bind(req.deleted)
    .bind(seq)
    .execute(&mut *tx)
    .await
    .map_err(fail)?;
    tx.commit().await.map_err(fail)?;

    Ok(StatusCode::NO_CONTENT)
}
