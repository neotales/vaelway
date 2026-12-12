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
}
