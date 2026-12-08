//! Custom thread-safe Prometheus `metrics::Recorder`, text `0.0.4` exposition renderer,
//! and structured JSON summary DTO.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use serde::{Deserialize, Serialize};

/// Canonical Prometheus metric names emitted across Vaelway crates.
pub mod metric_names {
    /// Access-log entries lost to queue pressure or sink/serialization failures.
    pub const ACCESS_LOG_ERRORS_TOTAL: &str = "vaelway_access_log_errors_total";
    /// Total L7 HTTP requests handled (`labels: route, service, method, status`).
    pub const HTTP_REQUESTS_TOTAL: &str = "vaelway_http_requests_total";
    /// L7 HTTP request latency histogram in seconds (`labels: route, service, method`).
    pub const HTTP_REQUEST_DURATION_SECONDS: &str = "vaelway_http_request_duration_seconds";
    /// Total upstream HTTP requests (`labels: service, slot, upstream, status`).
    pub const UPSTREAM_REQUESTS_TOTAL: &str = "vaelway_upstream_requests_total";
    /// Total upstream transport/timeout errors (`labels: service, slot, upstream, kind`).
    pub const UPSTREAM_ERRORS_TOTAL: &str = "vaelway_upstream_errors_total";
    /// Current active client/upstream connections (`labels: listener` or `service`).
    pub const ACTIVE_CONNECTIONS: &str = "vaelway_active_connections";
    /// Total L4 TCP connections accepted (`labels: service, mode`).
    pub const TCP_CONNECTIONS_TOTAL: &str = "vaelway_tcp_connections_total";
    /// Total L4 TCP bytes transferred (`labels: service, direction`).
    pub const TCP_BYTES_TOTAL: &str = "vaelway_tcp_bytes_total";
    /// Certificate expiration timestamp in Unix epoch seconds (`labels: domain`).
    pub const CERT_EXPIRY_TIMESTAMP_SECONDS: &str = "vaelway_cert_expiry_timestamp_seconds";
    /// Total successful configuration reloads (`labels: source`).
    pub const CONFIG_RELOADS_TOTAL: &str = "vaelway_config_reloads_total";
    /// Total failed configuration reloads (`labels: source`).
    pub const CONFIG_RELOAD_ERRORS_TOTAL: &str = "vaelway_config_reload_errors_total";
    /// Authoritative Blue/Green slot traffic weight `0..=100` (`labels: service, slot`).
    pub const DEPLOY_SLOT_WEIGHT: &str = "vaelway_deploy_slot_weight";
    /// Total deployment rollbacks (`labels: service, reason`).
    pub const DEPLOY_ROLLBACKS_TOTAL: &str = "vaelway_deploy_rollbacks_total";
    /// Circuit breaker state (`0=closed, 1=open, 0.5=half_open`) (`labels: service, upstream`).
    pub const CIRCUIT_BREAKER_STATE: &str = "vaelway_circuit_breaker_state";
}

/// Fixed Prometheus latency histogram bucket boundaries (seconds), excluding `+Inf`.
pub const HISTOGRAM_BUCKETS: [(&str, f64); 12] = [
    ("0.001", 0.001),
    ("0.005", 0.005),
    ("0.01", 0.01),
    ("0.025", 0.025),
    ("0.05", 0.05),
    ("0.1", 0.1),
    ("0.25", 0.25),
    ("0.5", 0.5),
    ("1", 1.0),
    ("2.5", 2.5),
    ("5", 5.0),
    ("10", 10.0),
];

/// Structured JSON metrics summary returned by `GET /api/v1/metrics/summary`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsSummary {
    /// Total HTTP requests recorded across all routes/statuses.
    pub total_requests: u64,
    /// Total `2xx` HTTP responses.
    pub status_2xx: u64,
    /// Total `3xx` HTTP responses.
    pub status_3xx: u64,
    /// Total `4xx` HTTP responses.
    pub status_4xx: u64,
    /// Total `5xx` HTTP responses.
    pub status_5xx: u64,
    /// Total upstream requests.
    pub upstream_requests: u64,
    /// Total upstream errors.
    pub upstream_errors: u64,
    /// Approximate 50th percentile HTTP latency in milliseconds.
    pub latency_p50_ms: f64,
    /// Approximate 95th percentile HTTP latency in milliseconds.
    pub latency_p95_ms: f64,
    /// Approximate 99th percentile HTTP latency in milliseconds.
    pub latency_p99_ms: f64,
    /// Total active connections summed across active connection gauges.
    pub active_connections: u64,
    /// Total L4 TCP connections accepted.
    pub tcp_connections_total: u64,
    /// Total L4 TCP bytes transferred.
    pub tcp_bytes_total: u64,
    /// Total successful configuration reloads.
    pub config_reloads_total: u64,
    /// Total failed configuration reloads.
    pub config_reload_errors_total: u64,
    /// Total deployment rollbacks (manual and automatic).
    pub deploy_rollbacks_total: u64,
    /// Earliest certificate expiration Unix timestamp in seconds, if any certificate gauge exists.
    pub cert_min_expiry_timestamp_seconds: Option<f64>,
    /// Number of upstream circuit breakers currently open (`state >= 1.0`).
    pub open_circuit_breakers: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct MetricKey {
    name: String,
    labels: Vec<(String, String)>,
}

impl MetricKey {
    fn from_metrics_key(key: &Key) -> Self {
        let mut labels: Vec<(String, String)> = key
            .labels()
            .map(|label| (label.key().to_owned(), label.value().to_owned()))
            .collect();
        labels.sort();
        Self {
            name: key.name().to_owned(),
            labels,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MetricKind {
    Counter,
    Gauge,
    Histogram,
}

impl MetricKind {
    const fn as_prometheus_type(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

#[derive(Debug, Default)]
struct AtomicCounterHandle {
    value: AtomicU64,
}

impl CounterFn for AtomicCounterHandle {
    fn increment(&self, value: u64) {
        self.value.fetch_add(value, Ordering::Relaxed);
    }

    fn absolute(&self, value: u64) {
        let mut current = self.value.load(Ordering::Relaxed);
        while value > current {
            match self.value.compare_exchange_weak(
                current,
                value,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }
}

#[derive(Debug)]
struct AtomicGaugeHandle {
    bits: AtomicU64,
}

impl Default for AtomicGaugeHandle {
    fn default() -> Self {
        Self {
            bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }
}

impl AtomicGaugeHandle {
    fn get(&self) -> f64 {
        f64::from_bits(self.bits.load(Ordering::Relaxed))
    }

    fn update_with<F>(&self, f: F)
    where
        F: Fn(f64) -> f64,
    {
        let mut current_bits = self.bits.load(Ordering::Relaxed);
        loop {
            let next = f(f64::from_bits(current_bits));
            let next_bits = next.to_bits();
            match self.bits.compare_exchange_weak(
                current_bits,
                next_bits,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current_bits = actual,
            }
        }
    }
}

impl GaugeFn for AtomicGaugeHandle {
    fn increment(&self, value: f64) {
        self.update_with(|cur| cur + value);
    }

    fn decrement(&self, value: f64) {
        self.update_with(|cur| cur - value);
    }

    fn set(&self, value: f64) {
        self.bits.store(value.to_bits(), Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct AtomicHistogramHandle {
    buckets: [AtomicU64; 12],
    count: AtomicU64,
    sum_bits: AtomicU64,
}

impl Default for AtomicHistogramHandle {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }
}

impl AtomicHistogramHandle {
    fn record_sample(&self, value: f64) {
        if value.is_nan() {
            return;
        }
        for (idx, (_, bound)) in HISTOGRAM_BUCKETS.iter().enumerate() {
            if value <= *bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);

        if value.is_finite() {
            let mut current_bits = self.sum_bits.load(Ordering::Relaxed);
            loop {
                let next_bits = (f64::from_bits(current_bits) + value).to_bits();
                match self.sum_bits.compare_exchange_weak(
                    current_bits,
                    next_bits,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => current_bits = actual,
                }
            }
        }
    }

    fn snapshot(&self) -> ([u64; 12], u64, f64) {
        let buckets = std::array::from_fn(|idx| self.buckets[idx].load(Ordering::Relaxed));
        let count = self.count.load(Ordering::Relaxed);
        let sum = f64::from_bits(self.sum_bits.load(Ordering::Relaxed));
        (buckets, count, sum)
    }
}

impl HistogramFn for AtomicHistogramHandle {
    fn record(&self, value: f64) {
        self.record_sample(value);
    }
}

#[derive(Debug, Default)]
struct RegistryInner {
    descriptions: BTreeMap<String, (MetricKind, String)>,
    counters: BTreeMap<MetricKey, Arc<AtomicCounterHandle>>,
    gauges: BTreeMap<MetricKey, Arc<AtomicGaugeHandle>>,
    histograms: BTreeMap<MetricKey, Arc<AtomicHistogramHandle>>,
}

/// Thread-safe custom `metrics::Recorder` exporting Prometheus `0.0.4` text and JSON summaries.
#[derive(Clone, Debug, Default)]
pub struct PrometheusRecorder {
    inner: Arc<RwLock<RegistryInner>>,
}

impl PrometheusRecorder {
    /// Creates an empty [`PrometheusRecorder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloneable [`PrometheusHandle`] reading from this recorder's registry.
    pub fn handle(&self) -> PrometheusHandle {
        PrometheusHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    fn record_description(&self, key: &KeyName, kind: MetricKind, description: SharedString) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .descriptions
            .insert(key.as_str().to_owned(), (kind, description.into_owned()));
    }
}

impl Recorder for PrometheusRecorder {
    fn describe_counter(&self, key: KeyName, _unit: Option<Unit>, description: SharedString) {
        self.record_description(&key, MetricKind::Counter, description);
    }

    fn describe_gauge(&self, key: KeyName, _unit: Option<Unit>, description: SharedString) {
        self.record_description(&key, MetricKind::Gauge, description);
    }

    fn describe_histogram(&self, key: KeyName, _unit: Option<Unit>, description: SharedString) {
        self.record_description(&key, MetricKind::Histogram, description);
    }

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        let metric_key = MetricKey::from_metrics_key(key);
        if let Some(existing) = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .counters
            .get(&metric_key)
            .cloned()
        {
            return Counter::from_arc(existing);
        }

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handle = guard.counters.entry(metric_key).or_default().clone();
        Counter::from_arc(handle)
    }

    fn register_gauge(&self, key: &Key, _metadata: &Metadata<'_>) -> Gauge {
        let metric_key = MetricKey::from_metrics_key(key);
        if let Some(existing) = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .gauges
            .get(&metric_key)
            .cloned()
        {
            return Gauge::from_arc(existing);
        }

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handle = guard.gauges.entry(metric_key).or_default().clone();
        Gauge::from_arc(handle)
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        let metric_key = MetricKey::from_metrics_key(key);
        if let Some(existing) = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .histograms
            .get(&metric_key)
            .cloned()
        {
            return Histogram::from_arc(existing);
        }

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handle = guard.histograms.entry(metric_key).or_default().clone();
        Histogram::from_arc(handle)
    }
}

/// Read-only handle for rendering Prometheus `0.0.4` text exposition and computing [`MetricsSummary`].
#[derive(Clone, Debug)]
pub struct PrometheusHandle {
    inner: Arc<RwLock<RegistryInner>>,
}

impl PrometheusHandle {
    /// Renders all recorded metrics in deterministic alphabetical Prometheus `0.0.4` text format.
    pub fn render(&self) -> String {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Group every family alphabetically by metric name so `# HELP` / `# TYPE` headers appear once per family.
        let mut family_names: BTreeMap<String, MetricKind> = BTreeMap::new();
        for key in guard.counters.keys() {
            family_names.insert(key.name.clone(), MetricKind::Counter);
        }
        for key in guard.gauges.keys() {
            family_names.insert(key.name.clone(), MetricKind::Gauge);
        }
        for key in guard.histograms.keys() {
            family_names.insert(key.name.clone(), MetricKind::Histogram);
        }

        let mut out = String::new();
        for (name, kind) in family_names {
            if let Some((_, help)) = guard.descriptions.get(&name)
                && !help.trim().is_empty()
            {
                let escaped_help = escape_help_text(help);
                let _ = writeln!(out, "# HELP {name} {escaped_help}");
            }
            let _ = writeln!(out, "# TYPE {name} {}", kind.as_prometheus_type());

            match kind {
                MetricKind::Counter => {
                    for (key, handle) in &guard.counters {
                        if key.name == name {
                            let val = handle.value.load(Ordering::Relaxed);
                            write_metric_line(&mut out, &key.name, &key.labels, None, val);
                        }
                    }
                }
                MetricKind::Gauge => {
                    for (key, handle) in &guard.gauges {
                        if key.name == name {
                            let val = handle.get();
                            write_metric_line(
                                &mut out,
                                &key.name,
                                &key.labels,
                                None,
                                format_prom_f64(val),
                            );
                        }
                    }
                }
                MetricKind::Histogram => {
                    for (key, handle) in &guard.histograms {
                        if key.name == name {
                            let (buckets, count, sum) = handle.snapshot();
                            let bucket_name = format!("{name}_bucket");
                            for (idx, (le_str, _)) in HISTOGRAM_BUCKETS.iter().enumerate() {
                                write_metric_line(
                                    &mut out,
                                    &bucket_name,
                                    &key.labels,
                                    Some(("le", le_str)),
                                    buckets[idx],
                                );
                            }
                            write_metric_line(
                                &mut out,
                                &bucket_name,
                                &key.labels,
                                Some(("le", "+Inf")),
                                count,
                            );
                            let sum_name = format!("{name}_sum");
                            write_metric_line(
                                &mut out,
                                &sum_name,
                                &key.labels,
                                None,
                                format_prom_f64(sum),
                            );
                            let count_name = format!("{name}_count");
                            write_metric_line(&mut out, &count_name, &key.labels, None, count);
                        }
                    }
                }
            }
        }

        out
    }

    /// Computes a structured [`MetricsSummary`] snapshot from the current metric registry.
    pub fn summary(&self) -> MetricsSummary {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut summary = MetricsSummary::default();

        for (key, handle) in &guard.counters {
            let val = handle.value.load(Ordering::Relaxed);
            match key.name.as_str() {
                metric_names::HTTP_REQUESTS_TOTAL => {
                    summary.total_requests = summary.total_requests.saturating_add(val);
                    classify_status(&key.labels, val, &mut summary);
                }
                metric_names::UPSTREAM_REQUESTS_TOTAL => {
                    summary.upstream_requests = summary.upstream_requests.saturating_add(val);
                }
                metric_names::UPSTREAM_ERRORS_TOTAL => {
                    summary.upstream_errors = summary.upstream_errors.saturating_add(val);
                }
                metric_names::TCP_CONNECTIONS_TOTAL => {
                    summary.tcp_connections_total =
                        summary.tcp_connections_total.saturating_add(val);
                }
                metric_names::TCP_BYTES_TOTAL => {
                    summary.tcp_bytes_total = summary.tcp_bytes_total.saturating_add(val);
                }
                metric_names::CONFIG_RELOADS_TOTAL => {
                    summary.config_reloads_total = summary.config_reloads_total.saturating_add(val);
                }
                metric_names::CONFIG_RELOAD_ERRORS_TOTAL => {
                    summary.config_reload_errors_total =
                        summary.config_reload_errors_total.saturating_add(val);
                }
                metric_names::DEPLOY_ROLLBACKS_TOTAL => {
                    summary.deploy_rollbacks_total =
                        summary.deploy_rollbacks_total.saturating_add(val);
                }
                _ => {}
            }
        }

        let mut active_conns_sum = 0.0_f64;
        for (key, handle) in &guard.gauges {
            let val = handle.get();
            if !val.is_finite() {
                continue;
            }
            match key.name.as_str() {
                metric_names::ACTIVE_CONNECTIONS => {
                    if val > 0.0 {
                        active_conns_sum += val;
                    }
                }
                metric_names::CERT_EXPIRY_TIMESTAMP_SECONDS => {
                    summary.cert_min_expiry_timestamp_seconds =
                        Some(match summary.cert_min_expiry_timestamp_seconds {
                            Some(cur) => cur.min(val),
                            None => val,
                        });
                }
                metric_names::CIRCUIT_BREAKER_STATE if val >= 1.0 => {
                    summary.open_circuit_breakers = summary.open_circuit_breakers.saturating_add(1);
                }
                _ => {}
            }
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            summary.active_connections = active_conns_sum.round().max(0.0) as u64;
        }

        let mut agg_buckets = [0_u64; 12];
        let mut agg_count = 0_u64;
        for (key, handle) in &guard.histograms {
            if key.name == metric_names::HTTP_REQUEST_DURATION_SECONDS {
                let (buckets, count, _) = handle.snapshot();
                for (idx, bucket_val) in buckets.iter().enumerate() {
                    agg_buckets[idx] = agg_buckets[idx].saturating_add(*bucket_val);
                }
                agg_count = agg_count.saturating_add(count);
            }
        }

        summary.latency_p50_ms = histogram_quantile_ms(&agg_buckets, agg_count, 0.50);
        summary.latency_p95_ms = histogram_quantile_ms(&agg_buckets, agg_count, 0.95);
        summary.latency_p99_ms = histogram_quantile_ms(&agg_buckets, agg_count, 0.99);

        summary
    }
}

static GLOBAL_PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Installs the global [`PrometheusRecorder`] once and returns a [`PrometheusHandle`].
///
/// Safe and idempotent to call multiple times (including across parallel tests).
pub fn install_prometheus_recorder() -> PrometheusHandle {
    GLOBAL_PROMETHEUS_HANDLE
        .get_or_init(|| {
            let recorder = PrometheusRecorder::new();
            let handle = recorder.handle();
            let _ = metrics::set_global_recorder(recorder);
            handle
        })
        .clone()
}

fn classify_status(labels: &[(String, String)], count: u64, summary: &mut MetricsSummary) {
    for (k, v) in labels {
        if k == "status" || k == "status_class" {
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("2xx") {
                summary.status_2xx = summary.status_2xx.saturating_add(count);
                return;
            }
            if trimmed.eq_ignore_ascii_case("3xx") {
                summary.status_3xx = summary.status_3xx.saturating_add(count);
                return;
            }
            if trimmed.eq_ignore_ascii_case("4xx") {
                summary.status_4xx = summary.status_4xx.saturating_add(count);
                return;
            }
            if trimmed.eq_ignore_ascii_case("5xx") {
                summary.status_5xx = summary.status_5xx.saturating_add(count);
                return;
            }
            if let Ok(code) = trimmed.parse::<u16>() {
                match code {
                    200..=299 => summary.status_2xx = summary.status_2xx.saturating_add(count),
                    300..=399 => summary.status_3xx = summary.status_3xx.saturating_add(count),
                    400..=499 => summary.status_4xx = summary.status_4xx.saturating_add(count),
                    500..=599 => summary.status_5xx = summary.status_5xx.saturating_add(count),
                    _ => {}
                }
                return;
            }
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn histogram_quantile_ms(buckets: &[u64; 12], total_count: u64, quantile: f64) -> f64 {
    if total_count == 0 {
        return 0.0;
    }

    let rank = quantile.clamp(0.0, 1.0) * (total_count as f64);
    let mut prev_count = 0_u64;
    let mut lower_bound = 0.0_f64;

    for (idx, (_, upper_bound)) in HISTOGRAM_BUCKETS.iter().enumerate() {
        let cum_count = buckets[idx];
        if (cum_count as f64) >= rank {
            if cum_count <= prev_count {
                return upper_bound * 1000.0;
            }
            let bucket_count = (cum_count - prev_count) as f64;
            let fraction = (rank - (prev_count as f64)).max(0.0) / bucket_count;
            let seconds = lower_bound + fraction * (*upper_bound - lower_bound);
            return seconds * 1000.0;
        }
        prev_count = cum_count;
        lower_bound = *upper_bound;
    }

    // Rank fell above the highest finite bucket (+Inf); clamp to highest finite boundary in ms.
    HISTOGRAM_BUCKETS[HISTOGRAM_BUCKETS.len() - 1].1 * 1000.0
}

fn write_metric_line<V: std::fmt::Display>(
    out: &mut String,
    name: &str,
    labels: &[(String, String)],
    extra_label: Option<(&str, &str)>,
    value: V,
) {
    out.push_str(name);
    let has_labels = !labels.is_empty() || extra_label.is_some();
    if has_labels {
        out.push('{');
        let mut first = true;
        for (k, v) in labels {
            if extra_label.is_some() && k == "le" {
                continue;
            }
            if !first {
                out.push(',');
            }
            first = false;
            let _ = write!(out, "{k}=\"{}\"", escape_label_value(v));
        }
        if let Some((ek, ev)) = extra_label {
            if !first {
                out.push(',');
            }
            let _ = write!(out, "{ek}=\"{}\"", escape_label_value(ev));
        }
        out.push('}');
    }
    let _ = writeln!(out, " {value}");
}

fn escape_label_value(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn escape_help_text(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('\n', "\\n")
}

fn format_prom_f64(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value == f64::INFINITY {
        "+Inf".to_owned()
    } else if value == f64::NEG_INFINITY {
        "-Inf".to_owned()
    } else if value == 0.0 {
        "0".to_owned()
    } else {
        format!("{value}")
    }
}
