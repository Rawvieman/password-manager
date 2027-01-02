use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Serialize;
use uuid::Uuid;

use crate::AppState;
use crate::session::Session;
use crate::types::internal;

#[derive(Serialize)]
pub struct DeviceInfo {
    device_id: Uuid,
    name: String,
    last_used: f64, // seconds since 1970
    current: bool,
}

/// Every device that can get into the vault without the password: an open session, or
/// "Stay unlocked". A locked device with neither isn't listed: it needs the password anyway.
pub async fn list(
    State(app): State<AppState>,
    session: Session,
) -> Result<Json<Vec<DeviceInfo>>, StatusCode> {
    let rows: Vec<(Uuid, String, f64, bool)> = sqlx::query_as(
        "SELECT device_id, max(device_name), extract(epoch FROM max(last_used))::float8,
                coalesce(bool_or(device_id = $2), false)
         FROM (SELECT device_id, device_name, last_used FROM sessions
               WHERE user_id = $1 AND expires_at > now()
               UNION ALL
               SELECT device_id, device_name, last_used FROM device_keys
               WHERE user_id = $1 AND last_used > now() - interval '30 days') d
         GROUP BY device_id
         ORDER BY 3 DESC",
    )
    .bind(session.user_id)
    .bind(session.device_id)
    .fetch_all(&app.db)
    .await
    .map_err(internal)?;

    Ok(Json(
        rows.into_iter()
            .map(|(device_id, name, last_used, current)| DeviceInfo {
                device_id,
                name,
                last_used,
                current,
            })
            .collect(),
    ))
}

/// Signs a lost or old device out: ends its session and deletes its stay-unlocked key.
pub async fn sign_out(
    State(app): State<AppState>,
    session: Session,
    Path(device_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let sessions = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND device_id = $2")
        .bind(session.user_id)
        .bind(device_id)
        .execute(&app.db)
        .await
        .map_err(internal)?;
    let keys = sqlx::query("DELETE FROM device_keys WHERE user_id = $1 AND device_id = $2")
        .bind(session.user_id)
        .bind(device_id)
        .execute(&app.db)
        .await
        .map_err(internal)?;
    if sessions.rows_affected() + keys.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
}
