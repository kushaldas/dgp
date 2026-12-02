//! Stable API errors that do not disclose SQL, connection strings, or secrets.

use sea_orm::{DbErr, SqlErr};
use tunnelbana_runtime::actix_web::{HttpResponse, ResponseError, http::StatusCode};

/// Failures understood by directory API clients.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// No valid operator credential was supplied.
    #[error("authentication required")]
    Unauthorized,
    /// The authenticated principal lacks this capability or write privilege.
    #[error("operation not permitted")]
    Forbidden,
    /// The request violates a documented field constraint.
    #[error("{0}")]
    Invalid(&'static str),
    /// The entry is absent from the requested live or recycled collection.
    #[error("entry not found")]
    NotFound,
    /// A unique name or optimistic revision conflicts with existing data.
    #[error("name already exists or revision has changed")]
    Conflict,
    /// A durable authentication admission bucket is exhausted.
    #[error("too many authentication attempts")]
    RateLimited,
    /// An internal failure; details are deliberately not returned to callers.
    #[error("directory temporarily unavailable")]
    Unavailable,
}

impl From<DbErr> for ApiError {
    fn from(error: DbErr) -> Self {
        // Source and built-in guards use dedicated SQLSTATEs, never message matching.
        if let DbErr::Exec(sea_orm::RuntimeErr::SqlxError(ref inner))
        | DbErr::Query(sea_orm::RuntimeErr::SqlxError(ref inner)) = error
            && matches!(
                inner.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("DG001" | "DG002")
            )
        {
            return Self::Forbidden;
        }
        match error.sql_err() {
            Some(SqlErr::UniqueConstraintViolation(_)) => Self::Conflict,
            _ => {
                // Database diagnostics may contain personal data, so only log a class.
                tracing::error!(event = "directory_database_failure");
                Self::Unavailable
            }
        }
    }
}

impl ResponseError for ApiError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn error_response(&self) -> HttpResponse {
        let mut response = HttpResponse::build(self.status_code());
        response.insert_header(("Cache-Control", "no-store"));
        if matches!(self, Self::Unauthorized) {
            response.insert_header(("WWW-Authenticate", "Bearer"));
        }
        if matches!(self, Self::RateLimited) {
            response.insert_header(("Retry-After", "60"));
        }
        response.json(serde_json::json!({"error": self.to_string()}))
    }
}
