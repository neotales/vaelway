use anyhow::Result;
use clap::Parser;
use vaelway_bench::{micro, stats::BenchmarkReport};

#[derive(Debug, Parser)]
struct Options {
    #[arg(long, default_value_t = 5000)]
    iterations: usize,
    #[arg(long, default_value_t = 100)]
    warmup: usize,
    // Cargo supplies this marker to custom benchmark harnesses.
    #[arg(long, hide = true)]
    bench: bool,
}

#[allow(deprecated, reason = "workspace requires the ring crypto provider")]
fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let options = Options::parse();
    let report = BenchmarkReport {
        micro: micro::run(options.iterations, options.warmup)?,
        ..BenchmarkReport::default()
    };
    print!("{}", report.markdown());
    Ok(())
}
