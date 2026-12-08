//! Prometheus metrics recorder, OTLP trace export, rotating file logs, and audit sinks for Vaelway.

pub mod audit;
pub mod error;
pub mod logging;
pub mod otel;
pub mod prometheus;

pub use audit::{AuditQueryResponse, JsonlFileAuditSink, VaelwayAuditLog};
pub use error::ObservabilityError;
pub use logging::{AccessLogEntry, AccessLogger, LoggingGuard, init_logging};
pub use otel::{
    OtlpSpanExporter, SpanAttributeValue, SpanKind, SpanRecord, SpanStatusCode, TraceContext,
};
pub use prometheus::{
    HISTOGRAM_BUCKETS, MetricsSummary, PrometheusHandle, PrometheusRecorder,
    install_prometheus_recorder, metric_names,
};
