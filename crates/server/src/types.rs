use axum::{
    http::{StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

pub enum ApiError {
    Status(StatusCode),
    RetryAfter(u64),
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        ApiError::Status(status)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Status(status) => status.into_response(),
            ApiError::RetryAfter(secs) => (
                StatusCode::TOO_MANY_REQUESTS,
                [(RETRY_AFTER, secs.to_string())],
            )
                .into_response(),
        }
    }
}

pub fn internal(e: impl std::fmt::Display) -> StatusCode {
    eprintln!("internal error: {e}");
    StatusCode::INTERNAL_SERVER_ERROR
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
pub struct Email(pub String);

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
pub struct Base64(pub Vec<u8>);

impl TryFrom<String> for Base64 {
    type Error = base64::DecodeError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        URL_SAFE_NO_PAD.decode(s).map(Base64)
    }
}
