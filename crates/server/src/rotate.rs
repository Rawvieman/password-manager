use axum::{Json, extract::State, http::StatusCode};
use opaque_ke::{RegistrationUpload, ServerRegistration};
use serde::{Deserialize, Serialize};
use server::Suite;
use uuid::Uuid;

use crate::AppState;
use crate::items::{MAX_BLOB_BYTES, MAX_ITEMS, MIN_BLOB_BYTES};
use crate::login;
use crate::session::Session;
use crate::types::{Base64, internal};

#[derive(Deserialize)]
pub struct RotatedItem {
    item_id: Uuid,
    version: i64,
    blob: Base64,
}

#[derive(Deserialize)]
pub struct RotateRequest {
    login_id: Uuid,
    ke3: Base64,
    opaque_record: Base64,
    wrapped_vk: Base64,
    recovery_hash: Base64,
    items: Vec<RotatedItem>,
}

#[derive(Serialize)]
pub struct RotateResponse {
    vk_epoch: i32,
}

/// every item re-encrypted under the new key, the new OPAQUE record,
/// wrapped_vk and recovery hash, all in one transaction. Needs the session and a fresh KE3, like
/// a password change. Any item out of date and nothing is changed: the client pulls and tries again.
pub async fn rotate(
    State(app): State<AppState>,
    session: Session,
    Json(req): Json<RotateRequest>,
) -> Result<Json<RotateResponse>, StatusCode> {
    if req.wrapped_vk.0.len() != 72
        || req.recovery_hash.0.len() != 32
        || req.items.len() as i64 > MAX_ITEMS
        || req
            .items
            .iter()
            .any(|i| !(MIN_BLOB_BYTES..=MAX_BLOB_BYTES).contains(&i.blob.0.len()))
    {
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
    let count = req.items.len() as i64;
    // Locks the user's row, so no push can land before the commit, and reserves one server_seq
    // per item: other browsers pull them all.
    let (vk_epoch, last_seq): (i32, i64) = sqlx::query_as(
        "UPDATE users SET opaque_record = $2, wrapped_vk = $3, recovery_hash = $4,
                          vk_epoch = vk_epoch + 1, recovery_epoch = 0, server_seq = server_seq + $5
         WHERE user_id = $1
         RETURNING vk_epoch, server_seq",
    )
    .bind(user_id)
    .bind(record.as_slice())
    .bind(&req.wrapped_vk.0)
    .bind(&req.recovery_hash.0)
    .bind(count)
    .fetch_one(&mut *tx)
    .await
    .map_err(internal)?;

    // every stored item must be in the request, exactly once, at its next version
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM items WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
    if stored != count {
        return Err(StatusCode::CONFLICT); // dropping tx rolls everything back
    }
    // ponytail: one UPDATE per item, a few seconds for 5,000; one UPDATE ... FROM unnest(...) if that's too slow
    for (i, item) in req.items.iter().enumerate() {
        let done = sqlx::query(
            // updated_at stays: it is when the item went to the trash, for the 90-day purge
            "UPDATE items SET blob = $4, version = $3, server_seq = $5
             WHERE user_id = $1 AND item_id = $2 AND version = $3 - 1",
        )
        .bind(user_id)
        .bind(item.item_id)
        .bind(item.version)
        .bind(&item.blob.0)
        .bind(last_seq - count + 1 + i as i64)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        if done.rows_affected() != 1 {
            return Err(StatusCode::CONFLICT);
        }
    }

    // every other browser has the old key: they sign in again and set up with the new one
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user_id)
        .bind(&session.token_hash)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM device_keys WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;

    Ok(Json(RotateResponse { vk_epoch }))
}
