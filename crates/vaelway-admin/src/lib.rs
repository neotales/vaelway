//! Admin REST API, `OpenAPI` 3.1 specification, auth, audit logging, and embedded Dashboard UI for Vaelway.

pub mod auth;
mod auth_routes;
mod dashboard;
mod error;
pub mod openapi;
pub mod password;
mod routes;
pub mod server;
mod session;
pub mod state;

pub use auth::{AdminActor, AuthMaterial, AuthMode, RequestMeta};
pub use openapi::{DOCUMENTED_PATHS, build_openapi_spec};
pub use server::{AdminServer, build_router};
pub use state::{AdminDependencies, AdminState, IpListAdminOps};

/// Crate version reported by `GET /api/v1/status`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Re-exports used by the admin integration suite.
///
/// The integration test crate can only name this crate and its dev-dependencies. These
/// re-exports keep the suite on the locked dependency graph.
#[doc(hidden)]
pub mod external {
    pub use serde_json;
    pub use time;
    pub use tokio;
    pub use vaelway_config;
    pub use vaelway_core;
    pub use vaelway_deploy;
    pub use vaelway_observability;
    pub use vaelway_tls;
}
