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
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    markdown: bool,
}

#[derive(Debug, Args)]
struct Timing {
    #[arg(long, default_value_t = 32)]
    concurrency: usize,
    #[arg(long, default_value_t = 5)]
    duration: u64,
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
    Micro {
        #[arg(long, default_value_t = 5000)]
        iterations: usize,
        #[arg(long, default_value_t = 100)]
        warmup: usize,
        #[command(flatten)]
        output: Output,
    },
    Load {
        #[arg(long, default_value = "all")]
        scenario: String,
        #[arg(long)]
        target_url: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        insecure: bool,
        #[command(flatten)]
        timing: Timing,
        #[command(flatten)]
        output: Output,
    },
    /// Load-test an explicitly authorized remote service.
    External {
        #[arg(long)]
        url: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        insecure: bool,
        #[arg(long, default_value_t = 32)]
        concurrency: usize,
        #[arg(long, default_value_t = 10)]
        duration: u64,
        #[arg(long, default_value_t = 1)]
        warmup: u64,
        #[command(flatten)]
        output: Output,
    },
    All {
        #[arg(long, default_value_t = 5000)]
        iterations: usize,
        #[command(flatten)]
        timing: Timing,
        #[command(flatten)]
        output: Output,
    },
    Compare {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        current: PathBuf,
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
