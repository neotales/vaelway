//! L7 HTTP/1.1, HTTP/2, h2c, gRPC, WebSocket, and L4 protocol-aware TLS proxy engine for Vaelway.

mod compress;
mod cors;
pub mod engine;
mod framing;
mod h3;
pub mod health;
pub mod l4;
pub mod l7;
mod mirror;
pub mod proxy_protocol;
mod static_files;

pub use engine::ProxyEngine;
pub use health::{HealthRegistry, SelectedUpstream, UpstreamPoolState};
pub use l4::PrefixedStream;
pub use l7::CompiledRouter;

#[allow(deprecated)]
pub(crate) fn install_ring() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
mod rate_limit;
