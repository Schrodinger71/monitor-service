use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug)]
pub enum Error {
    Bad(String),
    NotFound,
    Internal(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Bad(message) | Error::Internal(message) => write!(f, "{message}"),
            Error::NotFound => write!(f, "не найден"),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(err: rusqlite::Error) -> Self {
        Error::Internal(err.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Internal(err.to_string())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Error::Bad(message) => (StatusCode::BAD_REQUEST, message),
            Error::NotFound => (StatusCode::NOT_FOUND, "не найден".to_string()),
            Error::Internal(message) => {
                eprintln!("ошибка: {message}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "внутренняя ошибка".to_string(),
                )
            }
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}
