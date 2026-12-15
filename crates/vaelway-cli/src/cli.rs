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
    #[arg(short, long, env = "VAELWAY_CONFIG")]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub conf_dir: Option<PathBuf>,
    #[arg(long)]
    pub dotenv: Option<PathBuf>,
}

impl Source {
    pub(crate) fn options(&self) -> vaelway_config::LoadOptions {
        vaelway_config::LoadOptions {
            main_file: self.config.clone().or_else(default_config_path),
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
    /// Manage file-backed dashboard credentials without a running server.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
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
    /// Inspect and manage named IP allow/deny lists via the Admin API.
    IpList {
        #[command(subcommand)]
        command: IpListCommand,
    },
}

#[derive(Debug, Args)]
pub(crate) struct Explain {
    #[arg(short, long, env = "VAELWAY_CONFIG")]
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
    #[arg(long)]
    pub client_ip: Option<std::net::IpAddr>,
}

/// Construct the Windows machine path, also testable on Unix.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_machine_config_path(program_data: Option<&std::ffi::OsStr>) -> PathBuf {
    PathBuf::from(program_data.unwrap_or_else(|| std::ffi::OsStr::new(r"C:\ProgramData")))
        .join("vaelway")
        .join("etc")
        .join("vaelway.ucl")
}

fn machine_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        windows_machine_config_path(std::env::var_os("ProgramData").as_deref())
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/vaelway/vaelway.ucl")
    }
}

fn resolve_config_path(env: Option<PathBuf>, local: PathBuf, machine: PathBuf) -> Option<PathBuf> {
    env.or_else(|| local.exists().then_some(local))
        .or_else(|| machine.exists().then_some(machine))
}

pub(crate) fn default_config_path() -> Option<PathBuf> {
    resolve_config_path(
        std::env::var_os("VAELWAY_CONFIG").map(PathBuf::from),
        PathBuf::from("vaelway.ucl"),
        machine_config_path(),
    )
}

#[derive(Debug, Args)]
pub(crate) struct AuthSource {
    #[arg(short, long, env = "VAELWAY_CONFIG")]
    pub config: Option<PathBuf>,
    #[arg(long, value_enum)]
    pub format: Option<Format>,
}

impl AuthSource {
    pub(crate) fn path(&self) -> PathBuf {
        self.config
            .clone()
            .or_else(default_config_path)
            .unwrap_or_else(|| PathBuf::from("vaelway.ucl"))
    }
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("password_input").args(["password_file", "password_env", "password_stdin", "generate"]).multiple(false)))]
pub(crate) struct PasswordInput {
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    #[arg(long)]
    pub password_env: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
    #[arg(long)]
    pub generate: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuthCommand {
    /// Create or update a dashboard user; no plaintext password enters argv.
    #[command(visible_alias = "add-user")]
    SetUser {
        username: String,
        #[command(flatten)]
        source: AuthSource,
        #[command(flatten)]
        password: PasswordInput,
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
    },
    /// Remove a dashboard user.
    RemoveUser {
        username: String,
        #[command(flatten)]
        source: AuthSource,
        #[arg(long)]
        if_exists: bool,
    },
    /// List usernames and roles, never hashes.
    ListUsers {
        #[command(flatten)]
        source: AuthSource,
    },
    /// Produce an Argon2id PHC hash for a secret manager or dotenv file.
    HashPassword {
        #[command(flatten)]
        password: PasswordInput,
    },
}

#[cfg(test)]
mod config_path_tests {
    use super::*;

    #[test]
    fn lookup_order_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("vaelway.ucl");
        let machine = dir.path().join("machine.ucl");
        assert!(resolve_config_path(None, local.clone(), machine.clone()).is_none());
        std::fs::write(&machine, "").unwrap();
        assert_eq!(
            resolve_config_path(None, local.clone(), machine.clone()),
            Some(machine.clone())
        );
        std::fs::write(&local, "").unwrap();
        assert_eq!(
            resolve_config_path(None, local.clone(), machine.clone()),
            Some(local.clone())
        );
        let env = dir.path().join("env.ucl");
        assert_eq!(
            resolve_config_path(Some(env.clone()), local, machine),
            Some(env)
        );
    }

    #[test]
    fn windows_machine_paths() {
        assert_eq!(
            windows_machine_config_path(None),
            PathBuf::from(r"C:\ProgramData").join("vaelway/etc/vaelway.ucl")
        );
        assert_eq!(
            windows_machine_config_path(Some(std::ffi::OsStr::new("D:/Data"))),
            PathBuf::from("D:/Data").join("vaelway/etc/vaelway.ucl")
        );
    }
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

#[derive(Debug, Subcommand)]
pub(crate) enum IpListCommand {
    /// List configured named IP lists and their sync/staleness status.
    List,
    /// Inspect active entries in a named IP list.
    Entries {
        name: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
    },
    /// Add or update a dynamic ban entry in an `api` IP list.
    Ban {
        name: String,
        cidr: String,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Remove an entry from an `api` IP list.
    Unban { name: String, cidr: String },
    /// Trigger an immediate refresh of a `file` or `http` IP list.
    Refresh { name: String },
}
