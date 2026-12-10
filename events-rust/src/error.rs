use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Application error. Everything the handlers can fail with.
#[derive(Debug, Clone, Copy)]
pub enum App {
    Http(StatusCode),
    HttpMsg(StatusCode, &'static str),
    Unavailable,
}

pub type R<T> = Result<T, App>;

impl App {
    pub fn bad() -> App {
        App::Http(StatusCode::BAD_REQUEST)
    }
}

impl From<tokio_postgres::Error> for App {
    fn from(e: tokio_postgres::Error) -> Self {
        // constraint / data errors are the caller's fault; anything else means
        // the database is not usable right now
        match e.code().map(|c| c.code().to_string()) {
            Some(c) if c.starts_with("22") || c.starts_with("23") => App::Http(StatusCode::BAD_REQUEST),
            _ => App::Unavailable,
        }
    }
}

impl From<deadpool_postgres::PoolError> for App {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        App::Unavailable
    }
}

impl IntoResponse for App {
    fn into_response(self) -> Response {
        let (code, msg) = match self {
            App::Http(c) => (c, None),
            App::HttpMsg(c, m) => (c, Some(m)),
            App::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("database not available"),
            ),
        };
        let body = match msg {
            Some(m) => json!({ "error": m }),
            None => json!({}),
        };
        (code, Json(body)).into_response()
    }
}
