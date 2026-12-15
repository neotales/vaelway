//! Command-line entry point. Performance work runs only when explicitly requested.
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, ensure};
use clap::{Args, Parser, Subcommand};
use vaelway_bench::{
    load, micro,
    stats::{BenchmarkReport, compare_reports},
};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Vaelway explicit micro-benchmarks, loopback load tests, and regression comparison"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct Output {
    /// Write JSON report to this path.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Print a Markdown report instead of JSON.
    #[arg(long)]
    markdown: bool,
}

#[derive(Debug, Args)]
struct Timing {
    /// Number of concurrent clients.
    #[arg(long, default_value_t = 32)]
    concurrency: usize,
    /// Measurement duration in seconds.
    #[arg(long, default_value_t = 5)]
    duration: u64,
    /// Warmup duration in seconds.
    #[arg(long, default_value_t = 1)]
    warmup: u64,
}
impl Timing {
    fn options(&self) -> load::LoadOptions {
        load::LoadOptions {
            concurrency: self.concurrency,
            duration: Duration::from_secs(self.duration),
            warmup: Duration::from_secs(self.warmup),
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run micro-benchmarks.
    Micro {
        /// Measurement iterations.
        #[arg(long, default_value_t = 5000)]
        iterations: usize,
        /// Warmup iterations.
        #[arg(long, default_value_t = 100)]
        warmup: usize,
        #[command(flatten)]
        output: Output,
    },
    /// Run loopback scenarios or an explicitly authorized target.
    Load {
        /// Loopback scenario; must be the default "all" with --target-url.
        #[arg(long, default_value = "all")]
        scenario: String,
        /// Target URL for an explicitly authorized remote service.
        #[arg(long)]
        target_url: Option<String>,
        /// Override the HTTP Host header.
        #[arg(long)]
        host: Option<String>,
        /// Disable TLS certificate verification (insecure).
        #[arg(long)]
        insecure: bool,
        #[command(flatten)]
        timing: Timing,
        #[command(flatten)]
        output: Output,
    },
    /// Load-test an explicitly authorized remote service.
    External {
        /// URL of the authorized remote service.
        #[arg(long)]
        url: String,
        /// Override the HTTP Host header.
        #[arg(long)]
        host: Option<String>,
        /// Disable TLS certificate verification (insecure).
        #[arg(long)]
        insecure: bool,
        /// Number of concurrent clients.
        #[arg(long, default_value_t = 32)]
        concurrency: usize,
        /// Measurement duration in seconds.
        #[arg(long, default_value_t = 10)]
        duration: u64,
        /// Warmup duration in seconds.
        #[arg(long, default_value_t = 1)]
        warmup: u64,
        #[command(flatten)]
        output: Output,
    },
    /// Run all micro-benchmarks and loopback load scenarios.
    All {
        /// Micro-benchmark measurement iterations.
        #[arg(long, default_value_t = 5000)]
        iterations: usize,
        #[command(flatten)]
        timing: Timing,
        #[command(flatten)]
        output: Output,
    },
    /// Run bounded RSS/FD soak (mixed H2+H3+files+compression+mirror+reload churn).
    Soak {
        /// Soak duration in seconds.
        #[arg(long, default_value_t = 30)]
        duration: u64,
        /// Warmup duration in seconds.
        #[arg(long, default_value_t = 3)]
        warmup: u64,
        /// Number of concurrent workers (split H2/H3).
        #[arg(long, default_value_t = 32)]
        concurrency: usize,
        /// Snapshot reload interval in milliseconds.
        #[arg(long, default_value_t = 100)]
        reload_interval_ms: u64,
        /// Maximum RSS growth percent over start snapshot.
        #[arg(long, default_value_t = 15.0)]
        max_rss_growth_pct: f64,
        /// Maximum RSS growth KiB floor over start snapshot.
        #[arg(long, default_value_t = 16_384)]
        max_rss_growth_kib: u64,
        /// Maximum open-FD delta before shutdown.
        #[arg(long, default_value_t = 4)]
        max_fd_delta: usize,
        #[command(flatten)]
        output: Output,
    },
    /// Compare benchmark reports for regressions.
    Compare {
        /// Baseline JSON report.
        #[arg(long)]
        baseline: PathBuf,
        /// Current JSON report.
        #[arg(long)]
        current: PathBuf,
        /// Maximum allowed regression percentage.
        #[arg(long, default_value_t = 15.0)]
        max_regression_pct: f64,
    },
}

fn emit(report: &BenchmarkReport, output: Output) -> Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    if let Some(path) = output.output {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, format!("{json}\n"))?;
    }
    if output.markdown {
        print!("{}", report.markdown());
    } else {
        println!("{json}");
    }
    Ok(())
}

#[tokio::main]
#[allow(deprecated, reason = "workspace requires the ring crypto provider")]
#[expect(clippy::too_many_lines, reason = "CLI dispatch kept together")]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let mut report = BenchmarkReport::default();
    match cli.command {
        Command::Micro {
            iterations,
            warmup,
            output,
        } => {
            report.micro = micro::run(iterations, warmup)?;
            emit(&report, output)?;
        }
        Command::Load {
            scenario,
            target_url,
            host,
            insecure,
            timing,
            output,
        } => {
            let opts = timing.options();
            if let Some(url) = target_url {
                ensure!(
                    scenario == "all",
                    "--target-url requires the default --scenario all"
                );
                report.load.insert(
                    "external".into(),
                    load::external(url, host, insecure, &opts).await?,
                );
            } else {
                ensure!(
                    host.is_none() && !insecure,
                    "--host/--insecure require --target-url"
                );
                report.load = load::run(&scenario, &opts).await?;
            }
            emit(&report, output)?;
        }
        Command::External {
            url,
            host,
            insecure,
            concurrency,
            duration,
            warmup,
            output,
        } => {
            let timing = Timing {
                concurrency,
                duration,
                warmup,
            };
            report.load.insert(
                "external".into(),
                load::external(url, host, insecure, &timing.options()).await?,
            );
            emit(&report, output)?;
        }
        Command::All {
            iterations,
            timing,
            output,
        } => {
            report.micro = micro::run(iterations, 100)?;
            report.load = load::run("all", &timing.options()).await?;
            emit(&report, output)?;
        }
        Command::Soak {
            duration,
            warmup,
            concurrency,
            reload_interval_ms,
            max_rss_growth_pct,
            max_rss_growth_kib,
            max_fd_delta,
            output,
        } => {
            let opts = load::SoakOptions {
                duration: Duration::from_secs(duration),
                warmup: Duration::from_secs(warmup),
                concurrency,
                reload_interval_ms,
                max_rss_growth_pct,
                max_rss_growth_kib,
                max_fd_delta,
            };
            let report = load::soak(&opts).await?;
            let passed = report.passed;
            let json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = output.output {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, format!("{json}\n"))?;
            }
            if output.markdown {
                print!("{}", report.markdown());
            } else {
                println!("{json}");
            }
            ensure!(passed, "soak failed: {:?}", report.failures);
        }
        Command::Compare {
            baseline,
            current,
            max_regression_pct,
        } => {
            let baseline = serde_json::from_slice(&std::fs::read(baseline)?)?;
            let current = serde_json::from_slice(&std::fs::read(current)?)?;
            let comparison = compare_reports(&baseline, &current, max_regression_pct);
            print!("{}", comparison.markdown());
            ensure!(comparison.passed, "performance regression detected");
        }
    }
    Ok(())
}
