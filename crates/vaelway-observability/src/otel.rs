//! W3C `traceparent`/`tracestate` propagation and batched OTLP/HTTP JSON trace span export.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use vaelway_core::config::OtelConfig;
use vaelx_audit_core::OtelContext;

use crate::error::ObservabilityError;

/// Default bounded queue capacity for pending OTLP spans before dropping on saturation.
const DEFAULT_SPAN_QUEUE_CAPACITY: usize = 4_096;

/// W3C Trace Context carrier propagating `trace_id`, `span_id`, and `parent_span_id` across
/// HTTP requests, span records, and `vaelx-audit` records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceContext {
    /// Lowercase 32-character hex W3C Trace ID.
    pub trace_id: String,
    /// Lowercase 16-character hex current Span ID.
    pub span_id: String,
    /// Optional lowercase 16-character hex parent Span ID.
    pub parent_span_id: Option<String>,
    /// W3C trace flags (`0x01` = sampled).
    pub trace_flags: u8,
    /// Optional W3C `tracestate` header value.
    pub trace_state: Option<String>,
    /// Logical `service.name` resource identifier.
    pub service_name: Option<String>,
}

impl TraceContext {
    /// Creates a new root trace context with cryptographically random 16-byte `trace_id`
    /// and 8-byte `span_id` generated via `getrandom`.
    pub fn new_root(
        service_name: Option<String>,
        sampled: bool,
    ) -> Result<Self, ObservabilityError> {
        let trace_id = random_nonzero_hex_16()?;
        let span_id = random_nonzero_hex_8()?;
        Ok(Self {
            trace_id,
            span_id,
            parent_span_id: None,
            trace_flags: u8::from(sampled),
            trace_state: None,
            service_name,
        })
    }

    /// Parses an inbound W3C `traceparent` (and optional `tracestate`), returning `None` if invalid.
    ///
    /// Preserves the incoming `trace_id`, sets `parent_span_id` to the inbound span ID, and
    /// generates a fresh local 8-byte `span_id`.
    pub fn from_traceparent(traceparent: &str, tracestate: Option<&str>) -> Option<Self> {
        let parsed = OtelContext::from_traceparent(traceparent, tracestate)?;
        let trace_id = parsed.trace_id?;
        let parent_span_id = parsed.parent_span_id?;
        let span_id = random_nonzero_hex_8().ok()?;
        Some(Self {
            trace_id,
            span_id,
            parent_span_id: Some(parent_span_id),
            trace_flags: parsed.trace_flags.unwrap_or(0x01),
            trace_state: parsed.trace_state,
            service_name: parsed.service_name,
        })
    }

    /// Extracts an inbound W3C context from optional HTTP headers, or generates a fresh root
    /// trace context when `traceparent` is missing or malformed.
    pub fn from_headers(
        traceparent: Option<&str>,
        tracestate: Option<&str>,
        service_name: Option<String>,
    ) -> Result<Self, ObservabilityError> {
        if let Some(raw) = traceparent
            && let Some(mut ctx) = Self::from_traceparent(raw, tracestate)
        {
            ctx.service_name = service_name;
            return Ok(ctx);
        }
        Self::new_root(service_name, true)
    }

    /// Creates a child span context inheriting `trace_id`, `trace_flags`, `trace_state`, and
    /// `service_name`, setting `parent_span_id` to this context's `span_id` and allocating a
    /// fresh 8-byte `span_id`.
    pub fn child_span(&self) -> Result<Self, ObservabilityError> {
        let span_id = random_nonzero_hex_8()?;
        Ok(Self {
            trace_id: self.trace_id.clone(),
            span_id,
            parent_span_id: Some(self.span_id.clone()),
            trace_flags: self.trace_flags,
            trace_state: self.trace_state.clone(),
            service_name: self.service_name.clone(),
        })
    }

    /// Formats the W3C `traceparent` header value (`00-{trace_id}-{span_id}-{flags:02x}`).
    pub fn to_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }

    /// Returns `true` when the sampled trace flag (`0x01`) is set.
    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }

    /// Converts this context into a [`vaelx_audit_core::OtelContext`].
    pub fn to_otel_context(&self) -> OtelContext {
        OtelContext {
            trace_id: Some(self.trace_id.clone()),
            span_id: Some(self.span_id.clone()),
            parent_span_id: self.parent_span_id.clone(),
            trace_flags: Some(self.trace_flags),
            trace_state: self.trace_state.clone(),
            service_name: self.service_name.clone(),
        }
    }
}

impl From<&TraceContext> for OtelContext {
    fn from(ctx: &TraceContext) -> Self {
        ctx.to_otel_context()
    }
}

impl From<TraceContext> for OtelContext {
    fn from(ctx: TraceContext) -> Self {
        ctx.to_otel_context()
    }
}

/// OTLP `SpanKind` enum mapped to OpenTelemetry numeric wire values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum SpanKind {
    /// Internal operation within the process.
    #[default]
    Internal = 1,
    /// Server-side handling of an inbound RPC or HTTP request.
    Server = 2,
    /// Client-side outbound RPC or HTTP upstream request.
    Client = 3,
    /// Asynchronous message producer.
    Producer = 4,
    /// Asynchronous message consumer.
    Consumer = 5,
}

/// OTLP span status code mapped to OpenTelemetry numeric wire values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum SpanStatusCode {
    /// Default unset status.
    #[default]
    Unset = 0,
    /// Operation completed successfully.
    Ok = 1,
    /// Operation ended with an error.
    Error = 2,
}

/// Typed span attribute value serialized into OTLP `AnyValue` JSON.
#[derive(Clone, Debug, PartialEq)]
pub enum SpanAttributeValue {
    /// UTF-8 string value (`stringValue`).
    String(String),
    /// Signed 64-bit integer value (`intValue`).
    Int(i64),
    /// 64-bit floating-point value (`doubleValue`).
    Float(f64),
    /// Boolean value (`boolValue`).
    Bool(bool),
}

impl From<String> for SpanAttributeValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for SpanAttributeValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<i64> for SpanAttributeValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<u16> for SpanAttributeValue {
    fn from(value: u16) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u32> for SpanAttributeValue {
    fn from(value: u32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<f64> for SpanAttributeValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<bool> for SpanAttributeValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// Completed OpenTelemetry span ready for batched OTLP/HTTP JSON export.
#[derive(Clone, Debug, PartialEq)]
pub struct SpanRecord {
    /// Lowercase 32-hex W3C Trace ID.
    pub trace_id: String,
    /// Lowercase 16-hex Span ID.
    pub span_id: String,
    /// Optional lowercase 16-hex parent Span ID.
    pub parent_span_id: Option<String>,
    /// Span operation name (e.g., `"HTTP GET /api/v1/users"`).
    pub name: String,
    /// OTLP span kind.
    pub kind: SpanKind,
    /// Span start time in nanoseconds since Unix epoch.
    pub start_time_unix_nano: u64,
    /// Span end time in nanoseconds since Unix epoch.
    pub end_time_unix_nano: u64,
    /// Span completion status code.
    pub status_code: SpanStatusCode,
    /// Optional error/status message.
    pub status_message: Option<String>,
    /// Structured span attributes.
    pub attributes: BTreeMap<String, SpanAttributeValue>,
}

impl SpanRecord {
    /// Creates a [`SpanRecord`] initialized from `ctx`, `name`, `kind`, and current timestamp.
    pub fn from_context(ctx: &TraceContext, name: impl Into<String>, kind: SpanKind) -> Self {
        let now_nano = system_time_to_unix_nano(SystemTime::now());
        Self {
            trace_id: ctx.trace_id.clone(),
            span_id: ctx.span_id.clone(),
            parent_span_id: ctx.parent_span_id.clone(),
            name: name.into(),
            kind,
            start_time_unix_nano: now_nano,
            end_time_unix_nano: now_nano,
            status_code: SpanStatusCode::Unset,
            status_message: None,
            attributes: BTreeMap::new(),
        }
    }

    /// Sets explicit start and end timestamps.
    #[must_use]
    pub fn with_times(mut self, start: SystemTime, end: SystemTime) -> Self {
        self.start_time_unix_nano = system_time_to_unix_nano(start);
        self.end_time_unix_nano = system_time_to_unix_nano(end);
        self
    }

    /// Sets explicit Unix nanosecond start and end timestamps.
    #[must_use]
    pub const fn with_unix_nanos(mut self, start_nano: u64, end_nano: u64) -> Self {
        self.start_time_unix_nano = start_nano;
        self.end_time_unix_nano = end_nano;
        self
    }

    /// Sets the span status code and optional message.
    #[must_use]
    pub fn with_status(mut self, code: SpanStatusCode, message: Option<String>) -> Self {
        self.status_code = code;
        self.status_message = message;
        self
    }

    /// Attaches a span attribute.
    #[must_use]
    pub fn with_attribute(
        mut self,
        key: impl Into<String>,
        value: impl Into<SpanAttributeValue>,
    ) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }
}

enum ExporterCommand {
    Span(Box<SpanRecord>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

/// Non-blocking batched OTLP/HTTP JSON span exporter.
#[derive(Debug)]
pub struct OtlpSpanExporter {
    enabled: bool,
    sample_rate: f64,
    tx: Option<mpsc::Sender<ExporterCommand>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dropped_spans: AtomicU64,
}

impl OtlpSpanExporter {
    /// Creates and starts an [`OtlpSpanExporter`] from [`OtelConfig`].
    ///
    /// When `config.enabled` is `false` or `config.endpoint` is `None`, returns a zero-cost
    /// disabled exporter without spawning background tasks or HTTP clients.
    pub fn new(config: &OtelConfig) -> Result<Self, ObservabilityError> {
        let sample_rate = config.sample_rate.clamp(0.0, 1.0);
        if !config.enabled {
            return Ok(Self::disabled());
        }
        let Some(ref raw_endpoint) = config.endpoint else {
            return Ok(Self::disabled());
        };
        let trimmed_endpoint = raw_endpoint.trim();
        if trimmed_endpoint.is_empty() {
            return Ok(Self::disabled());
        }

        let traces_url = normalize_traces_url(trimmed_endpoint);
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| ObservabilityError::Otlp(err.to_string()))?;

        let batch_size = config.batch_size.max(1);
        let export_interval = config
            .export_interval
            .as_duration()
            .max(Duration::from_millis(10));
        let queue_cap = batch_size
            .saturating_mul(8)
            .max(DEFAULT_SPAN_QUEUE_CAPACITY);
        let service_name = config.service_name.clone();

        let (tx, mut rx) = mpsc::channel::<ExporterCommand>(queue_cap);
        let handle = tokio::spawn(async move {
            let mut buffer: Vec<SpanRecord> = Vec::with_capacity(batch_size);
            let mut ticker = tokio::time::interval(export_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    maybe_cmd = rx.recv() => {
                        match maybe_cmd {
                            Some(ExporterCommand::Span(span)) => {
                                buffer.push(*span);
                                if buffer.len() >= batch_size {
                                    flush_batch(&client, &traces_url, &service_name, &mut buffer).await;
                                }
                            }
                            Some(ExporterCommand::Flush(ack)) => {
                                drain_rx_spans(&mut rx, &mut buffer);
                                while !buffer.is_empty() {
                                    let chunk_len = buffer.len().min(batch_size);
                                    let chunk: Vec<SpanRecord> = buffer.drain(..chunk_len).collect();
                                    send_otlp_payload(&client, &traces_url, &service_name, &chunk).await;
                                }
                                let _ = ack.send(());
                            }
                            Some(ExporterCommand::Shutdown(ack)) => {
                                drain_rx_spans(&mut rx, &mut buffer);
                                while !buffer.is_empty() {
                                    let chunk_len = buffer.len().min(batch_size);
                                    let chunk: Vec<SpanRecord> = buffer.drain(..chunk_len).collect();
                                    send_otlp_payload(&client, &traces_url, &service_name, &chunk).await;
                                }
                                let _ = ack.send(());
                                break;
                            }
                            None => {
                                while !buffer.is_empty() {
                                    let chunk_len = buffer.len().min(batch_size);
                                    let chunk: Vec<SpanRecord> = buffer.drain(..chunk_len).collect();
                                    send_otlp_payload(&client, &traces_url, &service_name, &chunk).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buffer.is_empty() {
                            flush_batch(&client, &traces_url, &service_name, &mut buffer).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            enabled: true,
            sample_rate,
            tx: Some(tx),
            worker: Mutex::new(Some(handle)),
            dropped_spans: AtomicU64::new(0),
        })
    }

    /// Creates a disabled no-op exporter.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            sample_rate: 0.0,
            tx: None,
            worker: Mutex::new(None),
            dropped_spans: AtomicU64::new(0),
        }
    }

    /// Returns `true` if export is active.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the count of spans dropped due to a saturated export channel.
    pub fn dropped_spans(&self) -> u64 {
        self.dropped_spans.load(Ordering::Relaxed)
    }

    /// Determines whether a trace with `trace_id` should be sampled under `sample_rate`.
    pub fn should_sample(&self, trace_id: &str) -> bool {
        if !self.enabled || self.sample_rate <= 0.0 {
            return false;
        }
        if self.sample_rate >= 1.0 {
            return true;
        }
        sample_trace_id(trace_id, self.sample_rate)
    }

    /// Enqueues `span` non-blockingly via `try_send`, dropping on full queue so proxy hot paths
    /// never block.
    pub fn record_span(&self, span: SpanRecord) {
        if !self.should_sample(&span.trace_id) {
            return;
        }
        let Some(ref tx) = self.tx else {
            return;
        };
        if tx.try_send(ExporterCommand::Span(Box::new(span))).is_err() {
            self.dropped_spans.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Flushes all currently queued spans to the OTLP collector and waits for completion.
    pub async fn flush(&self) {
        let Some(ref tx) = self.tx else {
            return;
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        if tx.send(ExporterCommand::Flush(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }

    /// Flushes remaining spans and gracefully terminates the background export worker.
    pub async fn shutdown(&self) {
        if let Some(ref tx) = self.tx {
            let (ack_tx, ack_rx) = oneshot::channel();
            if tx.send(ExporterCommand::Shutdown(ack_tx)).await.is_ok() {
                let _ = ack_rx.await;
            }
        }
        let handle = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(join) = handle {
            let _ = join.await;
        }
    }
}

fn drain_rx_spans(rx: &mut mpsc::Receiver<ExporterCommand>, buffer: &mut Vec<SpanRecord>) {
    while let Ok(cmd) = rx.try_recv() {
        if let ExporterCommand::Span(span) = cmd {
            buffer.push(*span);
        }
    }
}

async fn flush_batch(
    client: &reqwest::Client,
    traces_url: &str,
    service_name: &str,
    buffer: &mut Vec<SpanRecord>,
) {
    if buffer.is_empty() {
        return;
    }
    let batch = std::mem::take(buffer);
    send_otlp_payload(client, traces_url, service_name, &batch).await;
}

async fn send_otlp_payload(
    client: &reqwest::Client,
    traces_url: &str,
    service_name: &str,
    spans: &[SpanRecord],
) {
    if spans.is_empty() {
        return;
    }
    let payload = build_otlp_json_payload(service_name, spans);
    match client.post(traces_url).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            tracing::warn!(
                status = %resp.status(),
                span_count = spans.len(),
                "otlp span export returned non-success status"
            );
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                span_count = spans.len(),
                "otlp span export request failed"
            );
        }
    }
}

fn normalize_traces_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

fn sample_trace_id(trace_id: &str, sample_rate: f64) -> bool {
    let tail = trace_id
        .get(trace_id.len().saturating_sub(16)..)
        .unwrap_or(trace_id);
    if let Ok(raw) = u64::from_str_radix(tail, 16) {
        #[allow(clippy::cast_precision_loss)]
        let ratio = (raw as f64) / (u64::MAX as f64);
        ratio < sample_rate
    } else {
        true
    }
}

fn system_time_to_unix_nano(time: SystemTime) -> u64 {
    let nanos = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

fn random_nonzero_hex_16() -> Result<String, ObservabilityError> {
    let mut bytes = [0_u8; 16];
    loop {
        getrandom::fill(&mut bytes).map_err(|err| ObservabilityError::Random(err.to_string()))?;
        if bytes.iter().any(|&b| b != 0) {
            return Ok(encode_lower_hex(&bytes));
        }
    }
}

fn random_nonzero_hex_8() -> Result<String, ObservabilityError> {
    let mut bytes = [0_u8; 8];
    loop {
        getrandom::fill(&mut bytes).map_err(|err| ObservabilityError::Random(err.to_string()))?;
        if bytes.iter().any(|&b| b != 0) {
            return Ok(encode_lower_hex(&bytes));
        }
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpExportTraceRequest<'a> {
    resource_spans: [OtlpResourceSpans<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpResourceSpans<'a> {
    resource: OtlpResource<'a>,
    scope_spans: [OtlpScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct OtlpResource<'a> {
    attributes: [OtlpKeyValue<'a>; 1],
}

#[derive(Serialize)]
struct OtlpScopeSpans<'a> {
    scope: OtlpInstrumentationScope<'a>,
    spans: Vec<OtlpSpan<'a>>,
}

#[derive(Serialize)]
struct OtlpInstrumentationScope<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpSpan<'a> {
    trace_id: &'a str,
    span_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<&'a str>,
    name: &'a str,
    kind: u8,
    start_time_unix_nano: String,
    end_time_unix_nano: String,
    attributes: Vec<OtlpKeyValue<'a>>,
    status: OtlpStatus<'a>,
}

#[derive(Serialize)]
struct OtlpStatus<'a> {
    code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

#[derive(Serialize)]
struct OtlpKeyValue<'a> {
    key: &'a str,
    value: OtlpAnyValue<'a>,
}

#[derive(Serialize)]
enum OtlpAnyValue<'a> {
    #[serde(rename = "stringValue")]
    String(&'a str),
    #[serde(rename = "intValue")]
    Int(String),
    #[serde(rename = "doubleValue")]
    Double(f64),
    #[serde(rename = "boolValue")]
    Bool(bool),
}

fn build_otlp_json_payload<'a>(
    service_name: &'a str,
    spans: &'a [SpanRecord],
) -> OtlpExportTraceRequest<'a> {
    let otlp_spans = spans
        .iter()
        .map(|span| OtlpSpan {
            trace_id: &span.trace_id,
            span_id: &span.span_id,
            parent_span_id: span.parent_span_id.as_deref(),
            name: &span.name,
            kind: span.kind as u8,
            start_time_unix_nano: span.start_time_unix_nano.to_string(),
            end_time_unix_nano: span.end_time_unix_nano.to_string(),
            attributes: span
                .attributes
                .iter()
                .map(|(k, v)| OtlpKeyValue {
                    key: k,
                    value: match v {
                        SpanAttributeValue::String(s) => OtlpAnyValue::String(s),
                        SpanAttributeValue::Int(i) => OtlpAnyValue::Int(i.to_string()),
                        SpanAttributeValue::Float(f) => OtlpAnyValue::Double(*f),
                        SpanAttributeValue::Bool(b) => OtlpAnyValue::Bool(*b),
                    },
                })
                .collect(),
            status: OtlpStatus {
                code: span.status_code as u8,
                message: span.status_message.as_deref(),
            },
        })
        .collect();

    OtlpExportTraceRequest {
        resource_spans: [OtlpResourceSpans {
            resource: OtlpResource {
                attributes: [OtlpKeyValue {
                    key: "service.name",
                    value: OtlpAnyValue::String(service_name),
                }],
            },
            scope_spans: [OtlpScopeSpans {
                scope: OtlpInstrumentationScope {
                    name: "vaelway-observability",
                    version: env!("CARGO_PKG_VERSION"),
                },
                spans: otlp_spans,
            }],
        }],
    }
}
