//! Error types for `vaelway-observability`.

use thiserror::Error;
use vaelway_core::error::VaelwayError;

/// Errors produced by metrics, tracing/logging, OTLP export, or audit subsystems.
#[derive(Debug, Error)]
pub enum ObservabilityError {
    /// Underlying filesystem or I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// HTTP client or OTLP export error.
    #[error("otlp export error: {0}")]
    Otlp(String),

    /// Logging or tracing subscriber initialization error.
    #[error("logging initialization error: {0}")]
    Logging(String),

    /// Cryptographic RNG error when generating trace/span IDs.
    #[error("random generation error: {0}")]
    Random(String),

    /// Audit sink or pipeline error.
    #[error("audit error: {0}")]
    Audit(#[from] vaelx_audit_core::AuditError),
}

impl From<ObservabilityError> for VaelwayError {
    fn from(err: ObservabilityError) -> Self {
        match err {
            ObservabilityError::Io(io_err) => Self::Io(io_err),
            ObservabilityError::Audit(audit_err) => Self::Audit(audit_err.to_string()),
            other => Self::Runtime(other.to_string()),
        }
    }
}
