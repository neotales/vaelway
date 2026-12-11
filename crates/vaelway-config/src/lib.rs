//! UCL parser, `conf.d/` loader, and hot-reloading configuration provider for Vaelway.

pub mod conf_dir;
pub mod edit;
pub mod loader;
pub mod provider;
pub mod ucl;

pub use conf_dir::ConfDirSource;
pub use loader::{
    ConfigFormat, ConfigLoadError, ConfigLoader, LoadOptions, LoadedConfig, json_to_value,
    render_starter_config, value_to_json,
};
pub use provider::{DEFAULT_FILE_PROVIDER_PRIORITY, DEFAULT_POLL_INTERVAL, FileConfigProvider};
pub use ucl::{MAX_INCLUDE_DEPTH, Span, UclError, UclSource, parse_ucl_file, parse_ucl_str};
