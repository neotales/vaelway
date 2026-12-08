//! Docker Engine container discovery and live label-driven `ConfigProvider` for Vaelway.

pub mod labels;
pub mod provider;

pub use labels::{
    DOCKER_PATCH_PRIORITY, DOCKER_SOURCE_NAME, LabelParseError, LabelParseOptions,
    parse_containers, parse_containers_with_options,
};
pub use provider::DockerConfigProvider;
