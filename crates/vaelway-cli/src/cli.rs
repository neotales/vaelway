//! Clap's declarative command and argument model.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "vaelway",
    version,
    about = "Reverse proxy and deployment control"
)]
pub(crate) struct Cli {
    /// Emit deterministic, machine-readable JSON (including errors).
    #[arg(long, global = true)]
    pub json: bool,
    #[arg(
        long,
        global = true,
        env = "VAELWAY_ADMIN_URL",
        default_value = "http://127.0.0.1:9090"
    )]
    pub admin_url: String,
    #[arg(
        long,
        global = true,
        env = "VAELWAY_ADMIN_TOKEN",
        hide_env_values = true
    )]
    pub token: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Args)]
pub(crate) struct Source {
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub conf_dir: Option<PathBuf>,
    #[arg(long)]
    pub dotenv: Option<PathBuf>,
}

impl Source {
    pub(crate) fn options(&self) -> vaelway_config::LoadOptions {
        vaelway_config::LoadOptions {
            main_file: self.config.clone().or_else(|| {
                let default = PathBuf::from("vaelway.ucl");
                default.exists().then_some(default)
            }),
            conf_dir: self.conf_dir.clone(),
            dotenv_file: self.dotenv.clone(),
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Format {
    Ucl,
    Toml,
    Yaml,
    Json,
}

impl From<Format> for vaelway_config::ConfigFormat {
    fn from(value: Format) -> Self {
        match value {
            Format::Ucl => Self::Ucl,
            Format::Toml => Self::Toml,
            Format::Yaml => Self::Yaml,
            Format::Json => Self::Json,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum SchemaKind {
    Config,
    Openapi,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Start listeners and drain gracefully on SIGINT/SIGTERM.
    Serve {
        #[command(flatten)]
        source: Source,
        #[arg(long)]
        log_level: Option<String>,
    },
    /// Write a valid starter configuration.
    Init {
        #[arg(long, value_enum, default_value = "ucl")]
        format: Format,
        #[arg(short, long, default_value = "vaelway.ucl")]
        output: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        with_dev_ca: bool,
        #[arg(long, default_value = "./vaelway-state")]
        state_dir: PathBuf,
    },
    /// Load, merge, interpolate and validate configuration (invalid: exit 2).
    Validate {
        #[command(flatten)]
        source: Source,
        #[arg(long)]
        print_resolved: bool,
    },
    /// Emit configuration JSON Schema or Admin `OpenAPI`.
    Schema {
        #[arg(long, value_enum, default_value = "config")]
        kind: SchemaKind,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Diagnose configuration and operational prerequisites.
    Doctor {
        #[command(flatten)]
        source: Source,
        #[arg(long)]
        check_upstreams: bool,
    },
    /// Dry-run routing and slot selection without sending proxy traffic.
    Explain(Explain),
    Status,
    Route {
        #[command(subcommand)]
        command: Route,
    },
    Deploy {
        #[command(subcommand)]
        command: Deploy,
    },
    Cert {
        #[command(subcommand)]
        command: Cert,
    },
    Audit {
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        #[arg(long)]
        prefix: Option<String>,
    },
    Config {
        #[command(subcommand)]
        command: Config,
    },
}

#[derive(Debug, Args)]
pub(crate) struct Explain {
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    #[arg(long, default_value = "localhost")]
    pub host: String,
    #[arg(long, default_value = "/")]
    pub path: String,
    #[arg(long, default_value = "GET")]
    pub method: String,
    #[arg(long, value_parser = header)]
    pub header: Vec<(String, String)>,
    #[arg(long)]
    pub slot_pin: Option<String>,
}

fn header(input: &str) -> Result<(String, String), String> {
    let (name, value) = input.split_once(':').ok_or("expected K:V")?;
    let name = reqwest::header::HeaderName::from_bytes(name.trim().as_bytes())
        .map_err(|error| error.to_string())?;
    reqwest::header::HeaderValue::from_str(value.trim()).map_err(|error| error.to_string())?;
    Ok((name.to_string(), value.trim().to_owned()))
}

#[derive(Debug, Subcommand)]
pub(crate) enum Route {
    List,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Deploy {
    List,
    Stage {
        service: String,
        #[arg(long)]
        slot: String,
        #[arg(long, required = true)]
        upstream: Vec<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    Shift {
        service: String,
        #[arg(long, required = true, value_parser = weight)]
        weight: Vec<(String, u8)>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    Promote {
        service: String,
        #[arg(long)]
        slot: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    Rollback {
        service: String,
        #[arg(long)]
        revision: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    History {
        #[arg(long)]
        service: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        limit: Option<u32>,
    },
}

fn weight(input: &str) -> Result<(String, u8), String> {
    let (slot, value) = input.split_once('=').ok_or("expected slot=weight")?;
    let value: u8 = value.parse().map_err(|_| "weight must be 0..=100")?;
    if slot.is_empty() || value > 100 {
        return Err("expected nonempty slot and weight 0..=100".into());
    }
    Ok((slot.to_owned(), value))
}

#[derive(Debug, Subcommand)]
pub(crate) enum Cert {
    List,
    Issue {
        #[arg(required = true, num_args = 1..)]
        domains: Vec<String>,
    },
    Renew {
        #[arg(long)]
        force: bool,
    },
    SelfSigned {
        #[arg(required = true, num_args = 1..)]
        domains: Vec<String>,
        #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u32).range(1..))]
        days: u32,
        #[arg(long)]
        local: bool,
        #[arg(long, default_value = "./vaelway-state")]
        state_dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum Config {
    Show,
    Reload,
    Rollback {
        revision_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}
