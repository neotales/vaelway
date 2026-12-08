//! Admin HTTP server lifecycle.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vaelway_core::error::VaelwayError;

use crate::auth::validate_admin_auth;
use crate::dashboard::validate_dashboard;
use crate::routes;
use crate::state::AdminState;

/// Admin control-plane HTTP server.
#[derive(Debug)]
pub struct AdminServer;

impl AdminServer {
    /// Binds the admin API and serves until `shutdown` is `true` or the sender is dropped.
    ///
    /// A bind port of `0` selects an ephemeral port. The returned address is the actual local
    /// address.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Auth`] when the bind address is not allowed to run without
    /// credentials. Returns [`VaelwayError::Config`] when dashboard or metrics paths collide with
    /// reserved routes. Returns [`VaelwayError::Io`] when the socket cannot be bound.
    pub async fn start(
        state: Arc<AdminState>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(SocketAddr, JoinHandle<Result<(), VaelwayError>>), VaelwayError> {
        validate_admin_auth(&state.config)?;
        validate_dashboard(&state.dashboard, &state.config)?;
        let listener = TcpListener::bind(state.config.bind).await?;
        let addr = listener.local_addr()?;
        let router = build_router(state);
        tracing::info!(%addr, "admin api listening");
        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(wait_for_shutdown(shutdown))
            .await
            .map_err(VaelwayError::from)
        });
        Ok((addr, handle))
    }
}

/// Builds the admin router, including auth middleware and optional dashboard assets.
pub fn build_router(state: Arc<AdminState>) -> axum::Router {
    routes::router(state)
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    loop {
        if shutdown.changed().await.is_err() || *shutdown.borrow() {
            return;
        }
    }
}
