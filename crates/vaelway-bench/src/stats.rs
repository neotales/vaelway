//! Exact nearest-rank percentiles and versioned, portable regression reports.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SampleStats {
    pub samples: usize,
    pub ops_per_sec: f64,
    pub mean_us: f64,
    pub min_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub p999_us: f64,
    pub max_us: f64,
    pub throughput_mib_s: f64,
    pub errors: u64,
    pub peak_rss_kib: Option<u64>,
}

impl SampleStats {
    /// Successful operations only; wall time includes unsuccessful attempts and drain time.
    #[allow(clippy::cast_precision_loss)]
    pub fn new(mut latencies: Vec<Duration>, elapsed: Duration, bytes: u64, errors: u64) -> Self {
        latencies.sort_unstable();
        let n = latencies.len();
        let percentile = |thousandths: usize| {
            if n == 0 {
                0.0
            } else {
                latencies[percentile_index(n, thousandths)].as_secs_f64() * 1e6
            }
        };
        let seconds = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
        Self {
            samples: n,
            ops_per_sec: n as f64 / seconds,
            mean_us: if n == 0 {
                0.0
            } else {
                latencies.iter().map(Duration::as_secs_f64).sum::<f64>() * 1e6 / n as f64
            },
            min_us: latencies.first().map_or(0.0, |d| d.as_secs_f64() * 1e6),
            p50_us: percentile(500),
            p95_us: percentile(950),
            p99_us: percentile(990),
            p999_us: percentile(999),
            max_us: latencies.last().map_or(0.0, |d| d.as_secs_f64() * 1e6),
            throughput_mib_s: bytes as f64 / 1_048_576.0 / seconds,
            errors,
            peak_rss_kib: peak_rss(),
        }
    }
}

fn percentile_index(samples: usize, thousandths: usize) -> usize {
    debug_assert!(samples > 0 && (1..=1000).contains(&thousandths));
    // Split before multiplying: samples * 999 can overflow on 32-bit hosts
    // with only ~4.3 million samples. The resulting rank never exceeds samples.
    (samples / 1000) * thousandths + ((samples % 1000) * thousandths).div_ceil(1000) - 1
}

fn peak_rss() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MicroResult {
    pub iterations: usize,
    pub stats: SampleStats,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LoadResult {
    pub concurrency: usize,
    pub duration_secs: f64,
    pub stats: SampleStats,
    pub proxy_overhead_us: Option<f64>,
    pub throughput_retained_pct: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: u32,
    pub git_sha: String,
    pub timestamp: String,
    pub rustc_version: String,
    pub os_arch: String,
    pub cpu_count: usize,
    pub micro: BTreeMap<String, MicroResult>,
    pub load: BTreeMap<String, LoadResult>,
}

fn command(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_else(
            || "unknown".into(),
            |o| String::from_utf8_lossy(&o.stdout).trim().into(),
        )
}

impl Default for BenchmarkReport {
    fn default() -> Self {
        Self {
            schema_version: 1,
            git_sha: command("git", &["rev-parse", "HEAD"]),
            timestamp: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            rustc_version: command("rustc", &["--version"]),
            os_arch: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            cpu_count: std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            micro: BTreeMap::new(),
            load: BTreeMap::new(),
        }
    }
}

impl BenchmarkReport {
    fn entries(&self) -> BTreeMap<String, &SampleStats> {
        self.micro
            .iter()
            .map(|(n, r)| (format!("micro/{n}"), &r.stats))
            .chain(
                self.load
                    .iter()
                    .map(|(n, r)| (format!("load/{n}"), &r.stats)),
            )
            .collect()
    }

    pub fn markdown(&self) -> String {
        let mut text = String::from(
            "| Scenario | ops/s | p50 µs | p99 µs | MiB/s | errors | peak RSS KiB |\n|---|---:|---:|---:|---:|---:|---:|\n",
        );
        for (name, s) in self.entries() {
            let _ = writeln!(
                text,
                "| {name} | {:.2} | {:.2} | {:.2} | {:.2} | {} | {} |",
                s.ops_per_sec,
                s.p50_us,
                s.p99_us,
                s.throughput_mib_s,
                s.errors,
                s.peak_rss_kib
                    .map_or_else(|| "n/a".into(), |v| v.to_string())
            );
        }
        for (name, r) in &self.load {
            if let (Some(us), Some(pct)) = (r.proxy_overhead_us, r.throughput_retained_pct) {
                let _ = writeln!(
                    text,
                    "\n{name}: mean proxy overhead {us:.2} µs; throughput retained {pct:.2}%."
                );
            }
        }
        text
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricDiff {
    pub scenario: String,
    pub metric: String,
    pub baseline: f64,
    pub current: f64,
    /// None means an increase from zero; pass/fail is still defined.
    pub regression_pct: Option<f64>,
    pub passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComparisonReport {
    pub passed: bool,
    pub issues: Vec<String>,
    pub diffs: Vec<MetricDiff>,
}

impl ComparisonReport {
    pub fn markdown(&self) -> String {
        let mut text = format!(
            "Comparison: **{}**\n\n| Scenario | Metric | Baseline | Current | Result |\n|---|---|---:|---:|---|\n",
            if self.passed { "PASS" } else { "FAIL" }
        );
        for d in &self.diffs {
            let _ = writeln!(
                text,
                "| {} | {} | {:.2} | {:.2} | {} |",
                d.scenario,
                d.metric,
                d.baseline,
                d.current,
                if d.passed { "PASS" } else { "FAIL" }
            );
        }
        for issue in &self.issues {
            let _ = writeln!(text, "\n- {issue}");
        }
        text
    }
}

pub fn compare_reports(
    baseline: &BenchmarkReport,
    current: &BenchmarkReport,
    max_regression_pct: f64,
) -> ComparisonReport {
    let mut result = ComparisonReport {
        passed: true,
        issues: Vec::new(),
        diffs: Vec::new(),
    };
    if baseline.schema_version != 1
        || current.schema_version != 1
        || !max_regression_pct.is_finite()
        || max_regression_pct < 0.0
    {
        result
            .issues
            .push("Unsupported schema or invalid regression threshold".into());
    }
    let entries = current.entries();
    for (name, b) in baseline.entries() {
        let Some(c) = entries.get(&name) else {
            result.issues.push(format!("Missing scenario: {name}"));
            continue;
        };
        if c.errors > 0 || c.samples == 0 {
            result
                .issues
                .push(format!("{name}: errors or no successful samples"));
        }
        for (metric, old, new, higher_better) in [
            ("ops_per_sec", b.ops_per_sec, c.ops_per_sec, true),
            ("p99_us", b.p99_us, c.p99_us, false),
            (
                "throughput_mib_s",
                b.throughput_mib_s,
                c.throughput_mib_s,
                true,
            ),
        ] {
            let change = if higher_better { old - new } else { new - old };
            let pct = if old == 0.0 {
                if change <= 0.0 { Some(0.0) } else { None }
            } else {
                Some(change / old * 100.0)
            };
            let passed = old.is_finite()
                && new.is_finite()
                && old >= 0.0
                && new >= 0.0
                && pct.is_some_and(|v| v <= max_regression_pct);
            result.diffs.push(MetricDiff {
                scenario: name.clone(),
                metric: metric.into(),
                baseline: old,
                current: new,
                regression_pct: pct,
                passed,
            });
        }
    }
    if baseline.entries().is_empty() {
        result.issues.push("Empty baseline".into());
    }
    result.passed = result.issues.is_empty() && result.diffs.iter().all(|d| d.passed);
    result
}

/// Point-in-time process memory/FD snapshot (Linux `/proc`); `None` off Linux.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMemorySnapshot {
    pub vm_rss_kib: u64,
    pub vm_hwm_kib: u64,
    pub open_fds: usize,
}

/// Samples current RSS/HWM and open-FD count on Linux via `/proc/self`.
#[must_use]
pub fn sample_process_memory() -> Option<ProcessMemorySnapshot> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut rss = 0_u64;
    let mut hwm = 0_u64;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = v
                .split_whitespace()
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("VmHWM:") {
            hwm = v
                .split_whitespace()
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or(0);
        }
    }
    let fds = std::fs::read_dir("/proc/self/fd").ok()?.count();
    Some(ProcessMemorySnapshot {
        vm_rss_kib: rss,
        vm_hwm_kib: hwm,
        open_fds: fds.saturating_sub(1),
    })
}

/// O(1)-memory streaming latency stats for soak (never accumulates samples).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StreamingStats {
    pub count: u64,
    pub errors: u64,
    pub bytes: u64,
    pub min_ns: u64,
    pub max_ns: u64,
    pub sum_ns: u128,
    /// Fixed log2 histogram over nanoseconds (64 buckets).
    pub buckets: Vec<u64>,
}

impl Default for StreamingStats {
    fn default() -> Self {
        Self {
            count: 0,
            errors: 0,
            bytes: 0,
            min_ns: 0,
            max_ns: 0,
            sum_ns: 0,
            buckets: vec![0; 64],
        }
    }
}

impl StreamingStats {
    /// Records one successful sample of `latency` transferring `bytes`.
    pub fn record(&mut self, latency: Duration, bytes: u64) {
        let ns = latency.as_nanos().min(u128::from(u64::MAX)) as u64;
        if self.count == 0 || ns < self.min_ns {
            self.min_ns = ns;
        }
        self.max_ns = self.max_ns.max(ns);
        self.sum_ns += u128::from(ns);
        self.count += 1;
        self.bytes += bytes;
        let bucket = if ns == 0 {
            0
        } else {
            63 - ns.leading_zeros() as usize
        };
        self.buckets[bucket.min(63)] += 1;
    }
    /// Records one failed sample.
    pub fn record_error(&mut self) {
        self.errors += 1;
    }
    /// Mean latency in microseconds (0 when empty).
    #[must_use]
    pub fn mean_us(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            (self.sum_ns as f64 / self.count as f64) / 1000.0
        }
    }
    /// Approximate percentile (microseconds) from the log histogram bucket upper bound.
    #[must_use]
    pub fn percentile_us(&self, thousandths: u64) -> f64 {
        if self.count == 0 {
            return 0.0;
        }
        let target = (self.count * thousandths).div_ceil(1000).max(1);
        let mut acc = 0_u64;
        for (i, &c) in self.buckets.iter().enumerate() {
            acc += c;
            if acc >= target {
                let upper_ns = if i >= 63 {
                    u64::MAX
                } else {
                    (1_u64 << (i + 1)) - 1
                };
                return upper_ns as f64 / 1000.0;
            }
        }
        self.max_ns as f64 / 1000.0
    }
    /// Merges another accumulator into this one.
    pub fn merge(&mut self, other: &Self) {
        if other.count > 0 && (self.count == 0 || other.min_ns < self.min_ns) {
            self.min_ns = other.min_ns;
        }
        self.max_ns = self.max_ns.max(other.max_ns);
        self.count += other.count;
        self.errors += other.errors;
        self.bytes += other.bytes;
        self.sum_ns += other.sum_ns;
        for (a, b) in self.buckets.iter_mut().zip(&other.buckets) {
            *a += *b;
        }
    }
}

/// One RSS/FD sample taken during a soak run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SoakPoint {
    pub elapsed_secs: f64,
    pub vm_rss_kib: u64,
    pub vm_hwm_kib: u64,
    pub open_fds: usize,
}

/// Result of a bounded RSS/FD soak run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SoakReport {
    pub duration_secs: f64,
    pub warmup_secs: f64,
    pub concurrency: usize,
    pub passed: bool,
    pub failures: Vec<String>,
    pub primary_errors: u64,
    pub total_samples: u64,
    pub bytes: u64,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p99_us: f64,
    pub ops_per_sec: f64,
    pub start: Option<ProcessMemorySnapshot>,
    pub peak: Option<ProcessMemorySnapshot>,
    pub pre_shutdown: Option<ProcessMemorySnapshot>,
    pub post_shutdown: Option<ProcessMemorySnapshot>,
    pub rss_slope_kib_per_sec: f64,
    pub points: Vec<SoakPoint>,
}

impl SoakReport {
    /// Human-readable Markdown summary.
    #[must_use]
    pub fn markdown(&self) -> String {
        let mut text = format!(
            "Soak: **{}** duration={:.0}s warmup={:.0}s concurrency={} samples={} errors={} mean_us={:.2} p50_us={:.2} p99_us={:.2} ops/s={:.2}\n",
            if self.passed { "PASS" } else { "FAIL" },
            self.duration_secs,
            self.warmup_secs,
            self.concurrency,
            self.total_samples,
            self.primary_errors,
            self.mean_us,
            self.p50_us,
            self.p99_us,
            self.ops_per_sec
        );
        let fmt = |label: &str, s: &Option<ProcessMemorySnapshot>| match s {
            Some(v) => format!(
                "{label}: rss_kib={} hwm_kib={} open_fds={}\n",
                v.vm_rss_kib, v.vm_hwm_kib, v.open_fds
            ),
            None => format!("{label}: n/a\n"),
        };
        text.push_str(&fmt("start", &self.start));
        text.push_str(&fmt("peak", &self.peak));
        text.push_str(&fmt("pre_shutdown", &self.pre_shutdown));
        text.push_str(&fmt("post_shutdown", &self.post_shutdown));
        let _ = writeln!(
            text,
            "rss_slope_kib_per_sec={:.2}",
            self.rss_slope_kib_per_sec
        );
        for f in &self.failures {
            let _ = writeln!(text, "- FAIL: {f}");
        }
        text
    }
}

/// OLS slope (KiB/s) over the second half of `points`; 0 when too few points.
#[must_use]
pub fn rss_slope_second_half(points: &[SoakPoint]) -> f64 {
    if points.len() < 2 {
        return 0.0;
    }
    let half = &points[points.len() / 2..];
    let n = half.len() as f64;
    let mx = half.iter().map(|p| p.elapsed_secs).sum::<f64>() / n;
    #[allow(clippy::cast_precision_loss)]
    let my = half.iter().map(|p| p.vm_rss_kib as f64).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for p in half {
        #[allow(clippy::cast_precision_loss)]
        let y = p.vm_rss_kib as f64;
        num += (p.elapsed_secs - mx) * (y - my);
        den += (p.elapsed_secs - mx).powi(2);
    }
    if den == 0.0 { 0.0 } else { num / den }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_percentiles_and_empty() {
        let s = SampleStats::new(
            (1..=1000).map(Duration::from_micros).collect(),
            Duration::from_secs(1),
            1_048_576,
            2,
        );
        assert_eq!(
            (
                s.p50_us.round(),
                s.p95_us.round(),
                s.p99_us.round(),
                s.p999_us.round()
            ),
            (500.0, 950.0, 990.0, 999.0)
        );
        assert_eq!(s.samples, 1000);
        assert!((s.ops_per_sec - 1000.0).abs() < f64::EPSILON);
        assert!((s.throughput_mib_s - 1.0).abs() < f64::EPSILON);
        assert_eq!(SampleStats::new(vec![], Duration::ZERO, 0, 0).samples, 0);
    }

    #[test]
    fn percentile_index_does_not_overflow_pointer_width() {
        for samples in [1, 2, 1000, 1001, 4_300_000, usize::MAX] {
            for thousandths in [1, 500, 950, 990, 999, 1000] {
                let expected = ((samples as u128) * (thousandths as u128)).div_ceil(1000) - 1;
                assert_eq!(
                    percentile_index(samples, thousandths),
                    usize::try_from(expected).unwrap()
                );
            }
        }
    }

    fn report() -> BenchmarkReport {
        let mut r = BenchmarkReport::default();
        r.micro.insert(
            "test".into(),
            MicroResult {
                iterations: 1,
                stats: SampleStats::new(
                    vec![Duration::from_micros(10)],
                    Duration::from_secs(1),
                    0,
                    0,
                ),
            },
        );
        r
    }

    #[test]
    fn json_round_trip() {
        let r = report();
        let decoded: BenchmarkReport =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(r, decoded);
    }

    #[test]
    fn regression_pass_fail_and_missing() {
        let b = report();
        assert!(compare_reports(&b, &b, 15.0).passed);
        let mut c = b.clone();
        c.micro.get_mut("test").unwrap().stats.ops_per_sec *= 0.8;
        assert!(!compare_reports(&b, &c, 15.0).passed);
        c = b.clone();
        c.micro.get_mut("test").unwrap().stats.p99_us *= 1.2;
        assert!(!compare_reports(&b, &c, 15.0).passed);
        c = b.clone();
        c.micro.get_mut("test").unwrap().stats.throughput_mib_s = 10.0;
        assert!(!compare_reports(&c, &b, 15.0).passed);
        c.micro.clear();
        assert!(!compare_reports(&b, &c, 15.0).passed);
        assert!(!compare_reports(&b, &b, f64::NAN).passed);
    }
    #[test]
    fn streaming_stats_bounded_and_percentiles() {
        let mut st = StreamingStats::default();
        for us in [1_u64, 2, 3, 1000] {
            st.record(Duration::from_micros(us), 10);
        }
        st.record_error();
        assert_eq!(st.count, 4);
        assert_eq!(st.errors, 1);
        assert_eq!(st.bytes, 40);
        assert_eq!(st.min_ns, 1000);
        assert!(st.mean_us() > 0.0);
        assert!(st.percentile_us(500) >= 1.0);
        assert!(sample_process_memory().is_none() || sample_process_memory().unwrap().open_fds > 0);
    }

    #[test]
    fn rss_slope_flat_and_rising() {
        let flat: Vec<SoakPoint> = (0..10)
            .map(|i| SoakPoint {
                elapsed_secs: f64::from(i),
                vm_rss_kib: 1000,
                vm_hwm_kib: 1000,
                open_fds: 10,
            })
            .collect();
        assert!(rss_slope_second_half(&flat).abs() < 1e-9);
        let rising: Vec<SoakPoint> = (0..10)
            .map(|i| SoakPoint {
                elapsed_secs: i as f64,
                vm_rss_kib: 1000 + 100 * i,
                vm_hwm_kib: 1000,
                open_fds: 10,
            })
            .collect();
        assert!((rss_slope_second_half(&rising) - 100.0).abs() < 1e-6);
    }
}
