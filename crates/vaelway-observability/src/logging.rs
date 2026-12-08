//! Rotating structured access logging and `tracing-subscriber` error logging initialization.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use time::format_description::FormatItem;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};
use tracing_appender::non_blocking::{ErrorCounter, NonBlocking, WorkerGuard};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer as _};
use vaelway_core::config::{FileLogConfig, LogFormat, LogRotation, ObservabilityConfig};

use crate::error::ObservabilityError;

const CLF_TIMESTAMP_FORMAT: &[FormatItem<'_>] =
    format_description!("[day]/[Month repr:short]/[year]:[hour]:[minute]:[second] +0000");

/// Structured HTTP/L4 access log entry emitted per completed request or connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessLogEntry {
    /// UTC timestamp when the request completed.
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Downstream client IP address.
    pub client_ip: String,
    /// HTTP method (or L4 protocol action such as `"TCP"`).
    pub method: String,
    /// Request `Host` / `:authority` or SNI hostname.
    pub host: String,
    /// Normalized request path (or `"-"` for L4).
    pub path: String,
    /// HTTP status code (or synthetic status for L4).
    pub status: u16,
    /// Response bytes sent to client.
    pub bytes_sent: u64,
    /// End-to-end request duration in milliseconds.
    pub latency_ms: f64,
    /// Matched target service name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Matched Blue/Green deployment slot name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    /// Selected upstream `host:port` endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// W3C Trace ID associated with the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Negotiated downstream TLS protocol version (e.g., `"TLSv1.3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    /// Client `User-Agent` header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Wire protocol (e.g., `"HTTP/1.1"`, `"HTTP/2.0"`, `"TCP"`).
    pub protocol: String,
}

impl AccessLogEntry {
    /// Formats the entry as a single JSON line (without trailing newline).
    pub fn to_json_line(&self) -> Result<String, ObservabilityError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Formats the entry in Apache/Nginx Combined Log Format (without trailing newline).
    pub fn to_combined_line(&self) -> String {
        let utc_ts = self.timestamp.to_offset(UtcOffset::UTC);
        let formatted_ts = utc_ts
            .format(CLF_TIMESTAMP_FORMAT)
            .unwrap_or_else(|_| "01/Jan/1970:00:00:00 +0000".to_owned());
        let user_agent = self
            .user_agent
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("-");

        let mut line = String::with_capacity(128);
        let _ = write!(
            line,
            "{} - - [{}] \"{} {} {}\" {} {} \"-\" \"{}\"",
            sanitize_clf_token(&self.client_ip),
            formatted_ts,
            sanitize_clf_token(&self.method),
            sanitize_clf_token(&self.path),
            sanitize_clf_token(&self.protocol),
            self.status,
            self.bytes_sent,
            sanitize_clf_quoted(user_agent),
        );
        line
    }
}

/// Non-blocking rotating file access logger.
#[derive(Debug)]
pub struct AccessLogger {
    format: LogFormat,
    writer: Option<NonBlocking>,
    _guard: Option<WorkerGuard>,
    failures: Arc<AtomicU64>,
    queue_errors: Option<ErrorCounter>,
    observed_queue_errors: AtomicU64,
}

impl AccessLogger {
    /// Creates a disabled no-op access logger.
    pub fn noop() -> Self {
        Self {
            format: LogFormat::Json,
            writer: None,
            _guard: None,
            failures: Arc::new(AtomicU64::new(0)),
            queue_errors: None,
            observed_queue_errors: AtomicU64::new(0),
        }
    }

    /// Initializes a rotating non-blocking access logger from [`FileLogConfig`].
    ///
    /// Returns a no-op logger when `config.enabled` is `false`.
    pub fn from_config(config: &FileLogConfig) -> Result<Self, ObservabilityError> {
        if !config.enabled {
            return Ok(Self::noop());
        }
        let appender = build_rolling_appender(config)?;
        let failures = Arc::new(AtomicU64::new(0));
        let (non_blocking, guard) = tracing_appender::non_blocking(CountingWriter {
            inner: appender,
            failures: Arc::clone(&failures),
        });
        let queue_errors = Some(non_blocking.error_counter());
        Ok(Self {
            format: config.format,
            writer: Some(non_blocking),
            _guard: Some(guard),
            failures,
            queue_errors,
            observed_queue_errors: AtomicU64::new(0),
        })
    }

    /// Returns `true` when file access logging is active.
    pub const fn is_enabled(&self) -> bool {
        self.writer.is_some()
    }

    /// Number of entries dropped by queue pressure, serialization, or sink write failures.
    pub fn dropped_entries(&self) -> u64 {
        let queued = self
            .queue_errors
            .as_ref()
            .map_or(0, |counter| counter.dropped_lines() as u64);
        let previous = self
            .observed_queue_errors
            .fetch_max(queued, Ordering::Relaxed);
        if queued > previous {
            metrics::counter!("vaelway_access_log_errors_total").increment(queued - previous);
        }
        self.failures.load(Ordering::Relaxed).saturating_add(queued)
    }

    fn record_failure(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("vaelway_access_log_errors_total").increment(1);
    }

    /// Writes a formatted access log line to the non-blocking rotating writer.
    pub fn log(&self, entry: &AccessLogEntry) {
        let Some(ref writer) = self.writer else {
            return;
        };
        let line = match self.format {
            LogFormat::Json => match entry.to_json_line() {
                Ok(json) => json,
                Err(err) => {
                    self.record_failure();
                    tracing::warn!(error = %err, "failed to serialize access log entry");
                    return;
                }
            },
            LogFormat::Combined => entry.to_combined_line(),
        };
        let mut handle = writer.clone();
        let mut bytes = line.into_bytes();
        bytes.push(b'\n');
        if handle.write_all(&bytes).is_err() {
            self.record_failure();
        }
        self.dropped_entries();
    }
}

struct CountingWriter<W> {
    inner: W,
    failures: Arc<AtomicU64>,
}

impl<W: std::io::Write> std::io::Write for CountingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self.inner.write_all(bytes) {
            Ok(()) => Ok(bytes.len()),
            Err(error) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                metrics::counter!("vaelway_access_log_errors_total").increment(1);
                Err(error)
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn sink_write_failures_are_counted_and_exported() {
        struct Failing;
        impl std::io::Write for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("injected write failure"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let recorder = crate::prometheus::PrometheusRecorder::new();
        let mut logger = AccessLogger::noop();
        let mut writer = CountingWriter {
            inner: Failing,
            failures: Arc::clone(&logger.failures),
        };
        metrics::with_local_recorder(&recorder, || {
            assert!(writer.write_all(b"entry\n").is_err());
            assert_eq!(logger.dropped_entries(), 1);
        });
        assert!(
            recorder
                .handle()
                .render()
                .contains("vaelway_access_log_errors_total 1")
        );
        // Keep the non-worker failure path covered too.
        logger.writer = None;
        logger.record_failure();
        assert_eq!(logger.dropped_entries(), 2);
    }

    #[test]
    fn bounded_queue_drops_are_visible_and_metrics_are_not_double_counted() {
        struct BlockFirst {
            started: std::sync::mpsc::SyncSender<()>,
            release: Option<std::sync::mpsc::Receiver<()>>,
        }
        impl std::io::Write for BlockFirst {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if let Some(release) = self.release.take() {
                    self.started.send(()).unwrap();
                    release.recv().unwrap();
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let (mut writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .buffered_lines_limit(1)
            .finish(BlockFirst {
                started: started_tx,
                release: Some(release_rx),
            });
        writer.write_all(b"first").unwrap();
        started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        writer.write_all(b"queued").unwrap();
        writer.write_all(b"dropped").unwrap();
        let recorder = crate::prometheus::PrometheusRecorder::new();
        let logger = AccessLogger {
            format: LogFormat::Json,
            queue_errors: Some(writer.error_counter()),
            writer: Some(writer),
            _guard: None,
            failures: Arc::new(AtomicU64::new(0)),
            observed_queue_errors: AtomicU64::new(0),
        };
        metrics::with_local_recorder(&recorder, || {
            assert_eq!(logger.dropped_entries(), 1);
            assert_eq!(logger.dropped_entries(), 1);
        });
        release_tx.send(()).unwrap();
        drop(guard);
        assert!(
            recorder
                .handle()
                .render()
                .contains("vaelway_access_log_errors_total 1")
        );
    }
}

/// Guard holding the non-blocking error log worker alive until dropped.
#[derive(Debug)]
pub struct LoggingGuard {
    _error_guard: Option<WorkerGuard>,
    initialized: bool,
}

impl LoggingGuard {
    /// Returns `true` if this call installed the global `tracing` subscriber.
    pub const fn was_initialized(&self) -> bool {
        self.initialized
    }
}

/// Initializes the global `tracing_subscriber` with `log_level`, stderr output, and an optional
/// dedicated rotating error log file (`WARN` and `ERROR` events).
///
/// Safe to call in tests: if a global subscriber is already registered, `try_init()` fails
/// gracefully and returns a [`LoggingGuard`] with `was_initialized() == false`.
pub fn init_logging(config: &ObservabilityConfig) -> Result<LoggingGuard, ObservabilityError> {
    let env_filter = EnvFilter::try_new(&config.log_level)
        .map_err(|err| ObservabilityError::Logging(format!("invalid log_level: {err}")))?;

    let (error_layer, error_guard) = if config.error_log.enabled {
        let appender = build_rolling_appender(&config.error_log)?;
        let (non_blocking, guard) = tracing_appender::non_blocking(appender);
        let layer = match config.error_log.format {
            LogFormat::Json => tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(non_blocking)
                .with_filter(LevelFilter::WARN)
                .boxed(),
            LogFormat::Combined => tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(non_blocking)
                .with_filter(LevelFilter::WARN)
                .boxed(),
        };
        (Some(layer), Some(guard))
    } else {
        (None, None)
    };

    let stderr_layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let subscriber = tracing_subscriber::registry()
        .with(env_filter)
        .with(stderr_layer)
        .with(error_layer);

    let initialized = subscriber.try_init().is_ok();
    Ok(LoggingGuard {
        _error_guard: if initialized { error_guard } else { None },
        initialized,
    })
}

pub(crate) fn build_rolling_appender(
    config: &FileLogConfig,
) -> Result<RollingFileAppender, ObservabilityError> {
    let path = &config.path;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            ObservabilityError::Logging(
                "log file path must end with a valid UTF-8 file name".into(),
            )
        })?;

    let rotation = match config.rotation {
        LogRotation::Daily => Rotation::DAILY,
        LogRotation::Hourly => Rotation::HOURLY,
        LogRotation::Never => Rotation::NEVER,
    };

    RollingFileAppender::builder()
        .rotation(rotation)
        .filename_prefix(file_name)
        .build(parent)
        .map_err(|err| ObservabilityError::Logging(err.to_string()))
}

fn sanitize_clf_token(raw: &str) -> String {
    if raw.is_empty() {
        return "-".to_owned();
    }
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_control() || ch == '"' || ch.is_whitespace() {
                '_'
            } else {
                ch
            }
        })
        .collect()
}

fn sanitize_clf_quoted(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_control() {
                ' '
            } else if ch == '"' || ch == '\\' {
                '\''
            } else {
                ch
            }
        })
        .collect()
}
