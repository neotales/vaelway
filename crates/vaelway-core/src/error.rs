//! Error and validation types for Vaelway.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A single configuration validation error located at a specific config path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// Dotted configuration path where the issue occurred (e.g., `"routes.api.service"`).
    pub path: String,
    /// Human-readable description of the validation failure.
    pub message: String,
}

impl ValidationIssue {
    /// Creates a new [`ValidationIssue`] at `path` with `message`.
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

fn format_validation_issues(issues: &[ValidationIssue]) -> String {
    issues
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Top-level error type shared across all Vaelway crates.
#[derive(Debug, Error)]
pub enum VaelwayError {
    /// Configuration parsing, loading, or merging failed.
    #[error("configuration error: {0}")]
    Config(String),

    /// Declarative configuration failed semantic validation.
    #[error("validation failed: {}", format_validation_issues(.0))]
    Validation(Vec<ValidationIssue>),

    /// Underlying filesystem or network I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// TLS configuration, certificate loading, or handshake setup failed.
    #[error("tls error: {0}")]
    Tls(String),

    /// ACME RFC 8555 protocol or challenge error.
    #[error("acme error: {0}")]
    Acme(String),

    /// Blue/Green deployment orchestration or ledger error.
    #[error("deployment error: {0}")]
    Deploy(String),

    /// Pre-promotion slot health gate rejected the deployment transition.
    #[error("health gate failed: {0}")]
    HealthGate(String),

    /// Docker Engine discovery or event stream error.
    #[error("docker provider error: {0}")]
    Docker(String),

    /// Data-plane L7 or L4 proxy error.
    #[error("proxy error: {0}")]
    Proxy(String),

    /// Authentication or authorization failure.
    #[error("authentication error: {0}")]
    Auth(String),

    /// Audit pipeline or audit sink error.
    #[error("audit error: {0}")]
    Audit(String),

    /// Control-plane runtime orchestration error.
    #[error("runtime error: {0}")]
    Runtime(String),

    /// Requested resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Operation conflicted with current state.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Unexpected internal error.
    #[error("internal error: {0}")]
    Internal(String),
}
