//! Unified control-plane runtime, provider merger, and graceful lifecycle manager for Vaelway.
//!
//! See the crate README for configuration ownership and startup-only setting restrictions.

mod certificates;
pub mod ip_list_sync;
mod merger;
pub mod runtime;

pub use ip_list_sync::IpListController;
pub use runtime::{
    RunningVaelway, RuntimeHandle, RuntimeOptions, VaelwayRuntime, run_until_signal,
};
pub use vaelway_proxy::{CompiledRouter, l7::routing_host};
