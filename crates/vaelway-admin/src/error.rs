//! JSON error envelope shared by the admin API.

use std::fmt;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use vaelway_core::error::VaelwayError;

/// Admin API failure mapped to a stable JSON error envelope.
#[derive(Debug)]
pub(crate) enum ApiError {
    /// Domain error translated by [`status_for`].
    Domain(VaelwayError),
    /// Explicit HTTP status that does not come from [`VaelwayError`].
    Http {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
}

impl ApiError {
    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: message.into(),
        }
    }

    pub(crate) fn unauthorized(message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: message.into(),
        }
    }

    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: message.into(),
        }
    }

    pub(crate) fn service_unavailable(message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "service_unavailable",
            message: message.into(),
        }
    }

    pub(crate) fn rate_limited(message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: message.into(),
        }
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::Domain(err) => status_for(err).0,
            Self::Http { status, .. } => *status,
        }
    }

    pub(crate) fn message(&self) -> String {
        match self {
            Self::Domain(err) => err.to_string(),
            Self::Http { message, .. } => message.clone(),
        }
    }

    fn parts(&self) -> (StatusCode, &'static str, String) {
        match self {
            Self::Domain(err) => {
                let (status, code) = status_for(err);
                (status, code, err.to_string())
            }
            Self::Http {
                status,
                code,
                message,
            } => (*status, *code, message.clone()),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl From<VaelwayError> for ApiError {
    fn from(err: VaelwayError) -> Self {
        Self::Domain(err)
    }
}

fn status_for(err: &VaelwayError) -> (StatusCode, &'static str) {
    match err {
        VaelwayError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        VaelwayError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
        VaelwayError::HealthGate(_) => (StatusCode::CONFLICT, "health_gate"),
        VaelwayError::Validation(_) => (StatusCode::BAD_REQUEST, "validation"),
        VaelwayError::Config(_) => (StatusCode::BAD_REQUEST, "config"),
        VaelwayError::Deploy(_) => (StatusCode::BAD_REQUEST, "deploy"),
        VaelwayError::Auth(message) if is_forbidden(message) => {
            (StatusCode::FORBIDDEN, "forbidden")
        }
        VaelwayError::Auth(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
        VaelwayError::Acme(_) => (StatusCode::BAD_GATEWAY, "acme"),
        VaelwayError::Tls(_) => (StatusCode::INTERNAL_SERVER_ERROR, "tls"),
        VaelwayError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "io"),
        VaelwayError::Audit(_) => (StatusCode::INTERNAL_SERVER_ERROR, "audit"),
        VaelwayError::Runtime(_) => (StatusCode::INTERNAL_SERVER_ERROR, "runtime"),
        VaelwayError::Proxy(_) => (StatusCode::INTERNAL_SERVER_ERROR, "proxy"),
        VaelwayError::Docker(_) => (StatusCode::INTERNAL_SERVER_ERROR, "docker"),
        VaelwayError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    }
}

fn is_forbidden(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("forbidden") || lower.contains("scope")
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.parts();
        let body = json!({
            "error": {
                "code": code,
                "message": message,
            }
        });
        let mut response = (status, axum::Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED
            && let Ok(value) = HeaderValue::from_str("Bearer")
        {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }
        response
    }
}
