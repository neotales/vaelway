//! Multi-format configuration loader, environment interpolation, validation, and starter rendering.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use neotales_config::{
    Arguments, Builder, Case, Config, DotenvFile, Environment, IniFile, JsonFile, Reload, TomlFile,
    Value, YamlFile,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vaelway_core::config::IpListConfig;
use vaelway_core::traits::ConfigPatch;
use vaelway_core::{VaelwayConfig, VaelwayError};

use crate::conf_dir::ConfDirSource;
use crate::ucl::UclSource;

/// Structured configuration file formats supported for `vaelway init` and primary config files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFormat {
    /// Universal Configuration Language (`.ucl`).
    Ucl,
    /// TOML (`.toml`).
    Toml,
    /// YAML (`.yaml` / `.yml`).
    Yaml,
    /// JSON (`.json`).
    Json,
}

impl ConfigFormat {
    /// Detects a [`ConfigFormat`] from a file path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "ucl" | "conf" => Some(Self::Ucl),
            "toml" => Some(Self::Toml),
            "yaml" | "yml" => Some(Self::Yaml),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    /// Returns the canonical file extension (without leading dot) for this format.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Ucl => "ucl",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Json => "json",
        }
    }
}

impl fmt::Display for ConfigFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.extension())
    }
}

/// Options controlling how [`ConfigLoader`] discovers, merges, and interpolates configuration.
#[derive(Clone, Debug)]
pub struct LoadOptions {
    /// Optional path to the primary config file (`.ucl`, `.conf`, `.toml`, `.yaml`, `.yml`, `.json`, `.ini`).
    pub main_file: Option<PathBuf>,
    /// Optional `conf.d/` fragment directory.
    pub conf_dir: Option<PathBuf>,
    /// When `true`, a missing `conf_dir` fails loading instead of being treated as empty.
    pub conf_dir_required: bool,
    /// Optional `.env` file loaded before environment overrides and used during `${VAR}` expansion.
    pub dotenv_file: Option<PathBuf>,
    /// Process environment variable prefix (defaults to `Some("VAELWAY_")`).
    pub env_prefix: Option<String>,
    /// Optional fixed environment snapshot replacing `std::env::vars()` (useful for deterministic tests).
    pub env_overrides: Option<Vec<(String, String)>>,
    /// Optional tokenized CLI argument overrides (`--key=value`, `--flag`, `--no-flag`).
    pub args: Vec<OsString>,
    /// Whether to expand `${VAR}` / `${VAR:-default}` references in string values.
    pub interpolate_env: bool,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            main_file: None,
            conf_dir: None,
            conf_dir_required: false,
            dotenv_file: None,
            env_prefix: Some("VAELWAY_".to_owned()),
            env_overrides: None,
            args: Vec::new(),
            interpolate_env: true,
        }
    }
}

impl LoadOptions {
    /// Creates default [`LoadOptions`] with `VAELWAY_` environment prefix and interpolation enabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates [`LoadOptions`] configured with a primary config file.
    pub fn for_file(path: impl Into<PathBuf>) -> Self {
        Self {
            main_file: Some(path.into()),
            ..Self::default()
        }
    }

    /// Sets the primary configuration file path.
    #[must_use]
    pub fn with_main_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.main_file = Some(path.into());
        self
    }

    /// Sets the `conf.d/` fragment directory.
    #[must_use]
    pub fn with_conf_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.conf_dir = Some(dir.into());
        self
    }

    /// Sets whether a missing `conf.d/` directory should fail loading.
    #[must_use]
    pub const fn with_conf_dir_required(mut self, required: bool) -> Self {
        self.conf_dir_required = required;
        self
    }

    /// Sets an optional `.env` file path.
    #[must_use]
    pub fn with_dotenv_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.dotenv_file = Some(path.into());
        self
    }

    /// Sets or disables the environment variable prefix (`None` disables env source).
    #[must_use]
    pub fn with_env_prefix(mut self, prefix: Option<String>) -> Self {
        self.env_prefix = prefix;
        self
    }

    /// Supplies a fixed environment snapshot instead of reading `std::env`.
    #[must_use]
    pub fn with_env_overrides<K, V>(mut self, pairs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.env_overrides = Some(
            pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        );
        self
    }

    /// Sets CLI argument override tokens.
    #[must_use]
    pub fn with_args(mut self, args: impl IntoIterator<Item = OsString>) -> Self {
        self.args = args.into_iter().collect();
        self
    }

    /// Enables or disables `${VAR}` string interpolation.
    #[must_use]
    pub const fn with_interpolate_env(mut self, enabled: bool) -> Self {
        self.interpolate_env = enabled;
        self
    }
}

/// Validated configuration output together with the merged [`neotales_config::Value`] tree.
#[derive(Clone, Debug)]
pub struct LoadedConfig {
    /// Deserialized and semantically validated [`VaelwayConfig`].
    pub config: VaelwayConfig,
    /// Merged and interpolated configuration value tree.
    pub value: Value,
    /// Detected format of the primary config file, if any.
    pub format: Option<ConfigFormat>,
}

impl LoadedConfig {
    /// Converts this loaded configuration into a [`ConfigPatch`] for `vaelway-runtime`.
    pub fn to_config_patch(&self, source_name: impl Into<String>, priority: u16) -> ConfigPatch {
        ConfigPatch {
            source_name: source_name.into(),
            priority,
            fragment: value_to_json(&self.value),
            services: self.config.services.clone(),
            routes: self.config.routes.clone(),
            tcp_services: self.config.tcp_services.clone(),
            acme_domains: self.config.acme.domains.clone(),
        }
    }
}

/// Failure returned by [`ConfigLoader`].
#[derive(Debug, Error)]
pub enum ConfigLoadError {
    /// A surgical configuration edit failed without replacing the original file.
    #[error("configuration edit error: {0}")]
    Edit(String),
    /// Structured source filename and UCL line/column diagnostic.
    #[error("{0}")]
    Diagnostic(#[from] crate::ucl::UclError),
    /// Primary config file extension is not a supported format.
    #[error(
        "unsupported configuration file format (expected .ucl, .conf, .toml, .yaml, .yml, .json, or .ini)"
    )]
    UnsupportedFormat,
    /// Error from `neotales-config` source loading, merging, or strict deserialization.
    #[error("configuration load error: {0}")]
    Builder(#[from] neotales_config::Error),
    /// Error expanding `${VAR}` references in string values.
    #[error("environment interpolation error: {0}")]
    EnvExpand(#[from] neotales_env::EnvError),
    /// Semantic configuration validation failed.
    #[error("{0}")]
    Validation(VaelwayError),
    /// Internal failure serializing default config values.
    #[error("failed to construct default configuration tree: {0}")]
    Defaults(String),
}

impl From<ConfigLoadError> for VaelwayError {
    fn from(err: ConfigLoadError) -> Self {
        match err {
            ConfigLoadError::Validation(v) => v,
            other => Self::Config(other.to_string()),
        }
    }
}

/// Orchestrates ordered configuration loading, interpolation, and validation via `neotales-config`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConfigLoader;

impl ConfigLoader {
    /// Loads, interpolates, deserializes, and validates configuration once.
    pub fn load(options: &LoadOptions) -> Result<LoadedConfig, ConfigLoadError> {
        let builder = Self::build_builder(options)?;
        let snapshot = builder
            .build()
            .map_err(|err| Self::source_error(options, err))?;
        Self::process_snapshot(&snapshot, options)
    }

    /// Builds a reloadable [`neotales_config::Reload`] handle and validates the initial snapshot.
    pub fn build_reloadable(
        options: &LoadOptions,
    ) -> Result<(Reload, LoadedConfig), ConfigLoadError> {
        let builder = Self::build_builder(options)?;
        let reload = builder
            .build_reloadable()
            .map_err(|err| Self::source_error(options, err))?;
        let snapshot = reload.config();
        let loaded = Self::process_snapshot(&snapshot, options)?;
        Ok((reload, loaded))
    }

    fn source_error(options: &LoadOptions, fallback: neotales_config::Error) -> ConfigLoadError {
        if let Some(path) = &options.main_file
            && ConfigFormat::from_path(path) == Some(ConfigFormat::Ucl)
            && let Err(error) = UclSource::new(path).load_detailed()
        {
            return ConfigLoadError::Diagnostic(error);
        }
        if let Some(dir) = &options.conf_dir
            && let Err(error) = ConfDirSource::new(dir)
                .optional(!options.conf_dir_required)
                .load_detailed()
        {
            return ConfigLoadError::Diagnostic(error);
        }
        ConfigLoadError::Builder(fallback)
    }

    /// Processes an existing [`neotales_config::Config`] snapshot by interpolating `${VAR}` values,
    /// deserializing [`VaelwayConfig`], and running [`VaelwayConfig::validate`].
    pub fn process_snapshot(
        snapshot: &Config,
        options: &LoadOptions,
    ) -> Result<LoadedConfig, ConfigLoadError> {
        let mut value = snapshot
            .value()
            .cloned()
            .unwrap_or_else(|| Value::Map(BTreeMap::new()));

        let env_map = build_env_snapshot(options);
        if options.interpolate_env {
            expand_value_recursive(&mut value, &env_map, &[])?;
        }

        let hydrated = Builder::new().memory("merged", value.clone()).build()?;
        let mut config: VaelwayConfig = hydrated.load()?;
        if options.interpolate_env {
            config
                .resolve_secret_env_vars(|name| env_map.get(name).cloned())
                .map_err(|issues| ConfigLoadError::Validation(VaelwayError::Validation(issues)))?;
            // Runtime provider fragments must carry resolved credentials, not references or markers.
            sync_secret_values(&mut value, &mut config);
        }
        config
            .validate()
            .map_err(|issues| ConfigLoadError::Validation(VaelwayError::Validation(issues)))?;

        let format = options
            .main_file
            .as_deref()
            .and_then(ConfigFormat::from_path);

        Ok(LoadedConfig {
            config,
            value,
            format,
        })
    }

    /// Assembles a [`neotales_config::Builder`] in exact precedence order:
    /// `defaults -> main -> conf.d -> dotenv -> env -> args`.
    pub fn build_builder(options: &LoadOptions) -> Result<Builder, ConfigLoadError> {
        let defaults = defaults_value()?;
        let mut builder = Builder::new().memory("defaults", defaults);

        if let Some(main_path) = &options.main_file {
            let ext = main_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .ok_or(ConfigLoadError::UnsupportedFormat)?;

            builder = match ext.as_str() {
                "ucl" | "conf" => builder.source("main", UclSource::new(main_path)),
                "toml" => builder.toml_file("main", TomlFile::new(main_path)),
                "yaml" | "yml" => builder.yaml_file("main", YamlFile::new(main_path)),
                "json" => builder.json_file("main", JsonFile::new(main_path)),
                "ini" => builder.ini_file("main", IniFile::new(main_path)),
                _ => return Err(ConfigLoadError::UnsupportedFormat),
            };
        }

        if let Some(conf_dir) = &options.conf_dir {
            builder = builder.source(
                "conf.d",
                ConfDirSource::new(conf_dir).optional(!options.conf_dir_required),
            );
        }

        if let Some(dotenv_path) = &options.dotenv_file {
            let mut dotenv = DotenvFile::new(dotenv_path).optional(true);
            if let Some(pairs) = &options.env_overrides {
                dotenv = dotenv.with_environment(pairs.iter().cloned());
            }
            builder = builder.dotenv_file("dotenv", dotenv);
        }

        if let Some(prefix) = &options.env_prefix {
            let env_source = match &options.env_overrides {
                Some(pairs) => Environment::from_pairs(pairs.iter().cloned()),
                None => Environment::process(),
            }
            .prefix(prefix.clone())
            .separator("__")
            .case(Case::Lower);
            builder = builder.environment("env", env_source);
        }

        if !options.args.is_empty() {
            builder = builder.arguments("args", Arguments::new(options.args.clone()));
        }

        Ok(builder)
    }
}

fn defaults_value() -> Result<Value, ConfigLoadError> {
    let json = serde_json::to_value(VaelwayConfig::default())
        .map_err(|err| ConfigLoadError::Defaults(err.to_string()))?;
    Ok(json_to_value(&json))
}

fn build_env_snapshot(options: &LoadOptions) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();

    if let Some(dotenv_path) = &options.dotenv_file
        && let Ok(text) = fs::read_to_string(dotenv_path)
    {
        let doc = neotales_dotenv::parse(&text);
        if doc.first_invalid().is_none() {
            for (k, v) in doc.iter() {
                env_map.insert(k.to_owned(), v.to_owned());
            }
        }
    }

    match &options.env_overrides {
        Some(pairs) => {
            for (k, v) in pairs {
                env_map.insert(k.clone(), v.clone());
            }
        }
        None => {
            for (k, v) in std::env::vars() {
                env_map.insert(k, v);
            }
        }
    }

    env_map
}

#[expect(
    clippy::too_many_lines,
    reason = "secret fields enumerated for lifecycle coverage"
)]
fn sync_secret_values(value: &mut Value, config: &mut VaelwayConfig) {
    fn set(value: &mut Value, path: &[&str], replacement: Value) {
        if let Some((key, tail)) = path.split_first() {
            if let Value::Map(map) = value
                && let Some(child) = map.get_mut(*key)
            {
                set(child, tail, replacement);
            }
        } else {
            *value = replacement;
        }
    }
    if let Value::Map(root) = value
        && let Some(Value::Map(admin)) = root.get_mut("admin")
        && let Some(Value::Array(users)) = admin.get_mut("users")
    {
        for (raw, user) in users.iter_mut().zip(&config.admin.users) {
            if let Value::Map(raw) = raw {
                raw.insert(
                    "password_hash".into(),
                    Value::String(user.password_hash.expose().to_owned()),
                );
            }
        }
    }
    for (name, route) in &config.routes {
        if let Some(oidc) = &route.oidc {
            if let Some(secret) = &oidc.client_secret {
                set(
                    value,
                    &["routes", name, "oidc", "client_secret"],
                    Value::String(secret.expose().to_owned()),
                );
            }
            set(
                value,
                &["routes", name, "oidc", "cookie_secret"],
                Value::String(oidc.cookie_secret.expose().to_owned()),
            );
        }
    }
    if let Some(oidc) = &config.admin.oidc {
        if let Some(secret) = &oidc.client_secret {
            set(
                value,
                &["admin", "oidc", "client_secret"],
                Value::String(secret.expose().to_owned()),
            );
        }
        set(
            value,
            &["admin", "oidc", "cookie_secret"],
            Value::String(oidc.cookie_secret.expose().to_owned()),
        );
    }
    if let Some(secret) = &config.admin.session_secret {
        set(
            value,
            &["admin", "session_secret"],
            Value::String(secret.expose().to_owned()),
        );
    }
    if let Some(proxy) = &config.admin.trusted_proxy
        && let Some(secret) = &proxy.shared_secret
    {
        set(
            value,
            &["admin", "trusted_proxy", "shared_secret"],
            Value::String(secret.expose().to_owned()),
        );
    }
    set(
        value,
        &["admin", "bearer_tokens"],
        Value::Array(
            config
                .admin
                .bearer_tokens
                .iter()
                .map(|s| Value::String(s.expose().to_owned()))
                .collect(),
        ),
    );
    if let Some(secret) = &config.acme.eab_hmac_key {
        set(
            value,
            &["acme", "eab_hmac_key"],
            Value::String(secret.expose().to_owned()),
        );
    }
    if let Some(dns) = &mut config.acme.dns {
        for (name, secret) in dns.provider.secrets_mut() {
            // Map secrets are named `headers.<key>` / `env.<key>`; split only
            // on the first dot so keys containing dots stay intact.
            let replacement = Value::String(secret.expose().to_owned());
            if let Some(key) = name.strip_prefix("headers.") {
                set(value, &["acme", "dns", "headers", key], replacement);
            } else if let Some(key) = name.strip_prefix("env.") {
                set(value, &["acme", "dns", "env", key], replacement);
            } else {
                set(value, &["acme", "dns", &name], replacement);
            }
        }
    }
    if let Value::Map(root) = value
        && let Some(Value::Map(ip_lists)) = root.get_mut("ip_lists")
    {
        for (name, list_cfg) in &config.ip_lists {
            if let IpListConfig::Http { headers, .. } = list_cfg
                && let Some(Value::Map(list_map)) = ip_lists.get_mut(name)
                && let Some(Value::Map(header_map)) = list_map.get_mut("headers")
            {
                for (header_name, secret) in headers {
                    header_map.insert(
                        header_name.clone(),
                        Value::String(secret.expose().to_owned()),
                    );
                }
            }
        }
    }
}

fn expand_value_recursive(
    value: &mut Value,
    env_map: &BTreeMap<String, String>,
    path: &[&str],
) -> Result<(), ConfigLoadError> {
    if matches!(
        path,
        ["admin", "bearer_tokens" | "session_secret"]
            | ["admin", "users", "password_hash"]
            | ["admin", "trusted_proxy", "shared_secret"]
            | ["admin", "oidc", "client_secret" | "cookie_secret"]
            | ["routes", _, "oidc", "client_secret" | "cookie_secret"]
            | ["acme", "eab_hmac_key"]
            | ["acme", "dns", "headers" | "env", ..]
            | ["ip_lists", _, "headers", ..]
    ) || matches!(
        path,
        ["acme", "dns", field]
            if matches!(
                *field,
                "api_token"
                    | "api_key"
                    | "secret_api_key"
                    | "access_key_id"
                    | "secret_access_key"
                    | "session_token"
                    | "client_secret"
                    | "access_token"
                    | "service_account_json"
                    | "auth_token"
                    | "password"
            )
    ) {
        return Ok(());
    }
    match value {
        Value::String(text) => {
            if text.contains('$') {
                *text =
                    neotales_env::expand_with(text, |name| env_map.get(name).map(String::as_str))?;
            }
        }
        Value::Array(items) => {
            for item in items {
                expand_value_recursive(item, env_map, path)?;
            }
        }
        Value::Map(map) => {
            for (key, child) in map {
                let mut child_path = Vec::with_capacity(path.len() + 1);
                child_path.extend_from_slice(path);
                child_path.push(key.as_str());
                expand_value_recursive(child, env_map, &child_path)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Converts a [`serde_json::Value`] into a [`neotales_config::Value`].
pub fn json_to_value(json: &serde_json::Value) -> Value {
    match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Integer(i128::from(i))
            } else if let Some(u) = n.as_u64() {
                Value::Integer(i128::from(u))
            } else if let Some(f) = n.as_f64() {
                Value::Float(f)
            } else {
                Value::Null
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(items) => Value::Array(items.iter().map(json_to_value).collect()),
        serde_json::Value::Object(obj) => Value::Map(
            obj.iter()
                .map(|(k, v)| (k.clone(), json_to_value(v)))
                .collect(),
        ),
    }
}

/// Converts a [`neotales_config::Value`] into a [`serde_json::Value`].
pub fn value_to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Integer(i) => {
            if let Ok(v) = i64::try_from(*i) {
                serde_json::Value::Number(serde_json::Number::from(v))
            } else if let Ok(v) = u64::try_from(*i) {
                serde_json::Value::Number(serde_json::Number::from(v))
            } else {
                serde_json::Value::String(i.to_string())
            }
        }
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::DateTime(dt) => serde_json::Value::String(dt.as_str().to_owned()),
        Value::Array(items) => serde_json::Value::Array(items.iter().map(value_to_json).collect()),
        Value::Map(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                obj.insert(k.clone(), value_to_json(v));
            }
            serde_json::Value::Object(obj)
        }
        _ => unreachable!("unsupported neotales-config value variant"),
    }
}

/// Renders a valid, ready-to-run starter Vaelway configuration in the requested [`ConfigFormat`].
pub fn render_starter_config(format: ConfigFormat) -> String {
    match format {
        ConfigFormat::Ucl => STARTER_UCL.to_owned(),
        ConfigFormat::Toml => STARTER_TOML.to_owned(),
        ConfigFormat::Yaml => STARTER_YAML.to_owned(),
        ConfigFormat::Json => {
            let doc = serde_json::json!({
                "version": 1,
                "state_dir": "./vaelway-state",
                "listeners": {
                    "http": {
                        "bind": "127.0.0.1:8080",
                        "protocol": "http",
                        "tls": false,
                        "http2": true
                    }
                },
                "services": {
                    "app": {
                        "protocol": "http1",
                        "lb": "round_robin",
                        "upstreams": [
                            {
                                "address": "127.0.0.1:3000",
                                "weight": 1
                            }
                        ]
                    }
                },
                "routes": {
                    "default": {
                        "hosts": ["*"],
                        "paths": ["/{*rest}"],
                        "service": "app",
                        "websocket": true
                    }
                },
                "admin": {
                    "enabled": true,
                    "bind": "127.0.0.1:9090"
                }
            });
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned()) + "\n"
        }
    }
}

const STARTER_UCL: &str = r#"# Vaelway declarative configuration (UCL)
version = 1
state_dir = "./vaelway-state"

listeners "http" {
  bind = 127.0.0.1:8080
  protocol = http
  tls = false
  http2 = true
}

services "app" {
  protocol = http1
  lb = round_robin
  upstreams = [
    { address = 127.0.0.1:3000, weight = 1 }
  ]
}

routes "default" {
  hosts = ["*"]
  paths = ["/{*rest}"]
  service = app
  websocket = true
}

admin {
  enabled = true
  bind = 127.0.0.1:9090
}
"#;

const STARTER_TOML: &str = r#"# Vaelway declarative configuration (TOML)
version = 1
state_dir = "./vaelway-state"

[listeners.http]
bind = "127.0.0.1:8080"
protocol = "http"
tls = false
http2 = true

[services.app]
protocol = "http1"
lb = "round_robin"

[[services.app.upstreams]]
address = "127.0.0.1:3000"
weight = 1

[routes.default]
hosts = ["*"]
paths = ["/{*rest}"]
service = "app"
websocket = true

[admin]
enabled = true
bind = "127.0.0.1:9090"
"#;

const STARTER_YAML: &str = r#"# Vaelway declarative configuration (YAML)
version: 1
state_dir: ./vaelway-state

listeners:
  http:
    bind: 127.0.0.1:8080
    protocol: http
    tls: false
    http2: true

services:
  app:
    protocol: http1
    lb: round_robin
    upstreams:
      - address: 127.0.0.1:3000
        weight: 1

routes:
  default:
    hosts:
      - "*"
    paths:
      - "/{*rest}"
    service: app
    websocket: true

admin:
  enabled: true
  bind: 127.0.0.1:9090
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tempfile::tempdir;

    #[test]
    fn conf_extension_loads_as_ucl() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vaelway.conf");
        fs::write(&path, render_starter_config(ConfigFormat::Ucl)).unwrap();
        let loaded =
            ConfigLoader::load(&LoadOptions::for_file(&path).with_env_prefix(None)).unwrap();
        assert_eq!(loaded.format, Some(ConfigFormat::Ucl));
    }

    #[test]
    fn starter_configs_roundtrip_parse_and_validate_in_all_formats() {
        let dir = tempdir().unwrap();

        for format in [
            ConfigFormat::Ucl,
            ConfigFormat::Toml,
            ConfigFormat::Yaml,
            ConfigFormat::Json,
        ] {
            let content = render_starter_config(format);
            let path = dir.path().join(format!("vaelway.{format}"));
            fs::write(&path, content).unwrap();

            let opts = LoadOptions::for_file(&path).with_env_prefix(None);
            let loaded = ConfigLoader::load(&opts)
                .unwrap_or_else(|e| panic!("failed loading starter {format}: {e}"));
            assert_eq!(loaded.format, Some(format));
            assert_eq!(loaded.config.version, 1);
            assert!(loaded.config.listeners.contains_key("http"));
            assert!(loaded.config.services.contains_key("app"));
            assert!(loaded.config.routes.contains_key("default"));
            assert!(loaded.config.admin.enabled);
        }
    }

    #[test]
    fn precedence_and_env_interpolation_work_without_mutating_process_env() {
        let dir = tempdir().unwrap();
        let main_path = dir.path().join("vaelway.ucl");
        let conf_d = dir.path().join("conf.d");
        let dotenv_path = dir.path().join(".env");
        fs::create_dir(&conf_d).unwrap();

        fs::write(
            &main_path,
            r#"
            version = 1
            state_dir = "/from-main"
            listeners "http" {
                bind = 127.0.0.1:8080
                protocol = http
            }
            services "api" {
                upstreams = [{ address = "127.0.0.1:9001" }]
            }
            routes "api" {
                service = api
                paths = ["/api/{*rest}"]
            }
            admin {
                enabled = true
                bind = 127.0.0.1:9090
                bearer_tokens = ["${API_TOKEN}", "${FALLBACK_VAR:-default-val}"]
            }
            "#,
        )
        .unwrap();

        fs::write(
            conf_d.join("10-override.yaml"),
            "state_dir: /from-conf-d\nobservability:\n  log_level: warn\n",
        )
        .unwrap();

        fs::write(&dotenv_path, "API_TOKEN=secret-from-dotenv\n").unwrap();

        let opts = LoadOptions::for_file(&main_path)
            .with_conf_dir(&conf_d)
            .with_dotenv_file(&dotenv_path)
            .with_env_overrides([
                ("VAELWAY_OBSERVABILITY__LOG_LEVEL", "debug"),
                ("VAELWAY_ADMIN__BIND", "127.0.0.1:9095"),
            ])
            .with_args([OsString::from("--observability.log_level=trace")]);

        let loaded = ConfigLoader::load(&opts).expect("load with full precedence");

        // conf.d overrides main
        assert_eq!(loaded.config.state_dir, PathBuf::from("/from-conf-d"));
        // env overrides conf.d
        assert_eq!(
            loaded.config.admin.bind,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9095)
        );
        // args overrides env
        assert_eq!(loaded.config.observability.log_level, "trace");
        // ${VAR} and ${VAR:-default} interpolated
        assert_eq!(
            loaded.config.admin.bearer_tokens[0].expose(),
            "secret-from-dotenv"
        );
        assert_eq!(loaded.config.admin.bearer_tokens[1].expose(), "default-val");
    }

    #[test]
    fn oidc_secrets_resolve_single_pass_and_sync_to_patch() {
        let dir = tempdir().unwrap();
        let main_path = dir.path().join("vaelway.ucl");
        fs::write(
            &main_path,
            r#"
            version = 1
            listeners "http" {
                bind = 127.0.0.1:8080
                protocol = http
            }
            services "api" {
                upstreams = [{ address = "127.0.0.1:9001" }]
            }
            routes "api" {
                service = api
                oidc {
                    issuer = "http://127.0.0.1:18080"
                    client_id = "app"
                    client_secret = "${OIDC_CLIENT_SECRET}"
                    redirect_url = "http://127.0.0.1:8080/__vaelway/oidc/callback"
                    cookie_secret = "0123456789abcdef0123456789abcdef"
                    allow_insecure_http = true
                    allow_private_ips = true
                }
            }
            "#,
        )
        .unwrap();
        let opts = LoadOptions::for_file(&main_path)
            .with_env_prefix(None)
            .with_env_overrides([("OIDC_CLIENT_SECRET", "${NOT_EXPANDED_AGAIN}")]);
        let loaded = ConfigLoader::load(&opts).expect("load oidc config");
        let oidc = loaded.config.routes["api"].oidc.as_ref().unwrap();
        // Single-pass: the substituted value is not expanded a second time.
        assert_eq!(
            oidc.client_secret.as_ref().unwrap().expose(),
            "${NOT_EXPANDED_AGAIN}"
        );
        let patch = loaded.to_config_patch("file", 100);
        assert_eq!(
            patch.fragment["routes"]["api"]["oidc"]["client_secret"],
            "${NOT_EXPANDED_AGAIN}"
        );
        assert_eq!(
            patch.fragment["routes"]["api"]["oidc"]["cookie_secret"],
            "0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn to_config_patch_preserves_unredacted_fragment() {
        let dir = tempdir().unwrap();
        let main_path = dir.path().join("vaelway.ucl");
        fs::write(&main_path, render_starter_config(ConfigFormat::Ucl)).unwrap();

        let loaded = ConfigLoader::load(&LoadOptions::for_file(&main_path).with_env_prefix(None))
            .expect("load starter");
        let patch = loaded.to_config_patch("file", 100);
        assert_eq!(patch.source_name, "file");
        assert_eq!(patch.priority, 100);
        assert!(patch.services.contains_key("app"));
        assert!(patch.routes.contains_key("default"));
    }
    #[test]
    fn byte_size_fields_accept_integer_and_string_in_toml_json_ucl() {
        use vaelway_core::types::ConfigByteSize;
        let dir = tempdir().unwrap();
        let cases: [(ConfigFormat, &str, u64, u64); 3] = [
            (
                ConfigFormat::Ucl,
                r#"
                version = 1
                state_dir = "/tmp/vaelway-scalar-test"
                listeners "http" {
                    bind = 127.0.0.1:18080
                    protocol = http
                    proxy_protocol { enabled = true trusted_cidrs = ["127.0.0.1/32"] max_header_bytes = 1024 }
                }
                services "api" { upstreams = [{ address = "127.0.0.1:9001" }] }
                routes "api" { service = api compression { min_bytes = "1kib" } }
                "#,
                1024,
                1024,
            ),
            (
                ConfigFormat::Toml,
                r#"
                version = 1
                state_dir = "/tmp/vaelway-scalar-test"
                [listeners.http]
                bind = "127.0.0.1:18080"
                protocol = "http"
                [listeners.http.proxy_protocol]
                enabled = true
                trusted_cidrs = ["127.0.0.1/32"]
                max_header_bytes = "4kib"
                [services.api]
                upstreams = [{ address = "127.0.0.1:9001" }]
                [routes.api]
                service = "api"
                [routes.api.compression]
                min_bytes = 2048
                "#,
                2048,
                4096,
            ),
            (
                ConfigFormat::Json,
                r#"{"version":1,"state_dir":"/tmp/vaelway-scalar-test","listeners":{"http":{"bind":"127.0.0.1:18080","protocol":"http","proxy_protocol":{"enabled":true,"trusted_cidrs":["127.0.0.1/32"],"max_header_bytes":"1kib"}}},"services":{"api":{"upstreams":[{"address":"127.0.0.1:9001"}]}},"routes":{"api":{"service":"api","compression":{"min_bytes":512}}}}"#,
                512,
                1024,
            ),
        ];
        for (format, content, min_bytes, max_header) in cases {
            let path = dir.path().join(format!("vaelway.{format}"));
            fs::write(&path, content).unwrap();
            let loaded = ConfigLoader::load(&LoadOptions::for_file(&path).with_env_prefix(None))
                .unwrap_or_else(|e| panic!("load {format}: {e}"));
            let route = &loaded.config.routes["api"];
            assert_eq!(
                route.compression.as_ref().unwrap().min_bytes,
                ConfigByteSize::from_bytes(min_bytes),
                "{format} min_bytes"
            );
            assert_eq!(
                loaded.config.listeners["http"]
                    .proxy_protocol
                    .max_header_bytes,
                ConfigByteSize::from_bytes(max_header),
                "{format} max_header_bytes"
            );
        }
    }
}
