//! Shared admin server state.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use time::OffsetDateTime;
use vaelway_core::config::{AdminConfig, DashboardConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{
    AcmeAdminController, CertificateStore, ProxyStatusProvider, RuntimeControl, SlotHealthChecker,
};
use vaelway_deploy::DeploymentManager;
use vaelway_observability::{PrometheusHandle, VaelwayAuditLog};

use crate::auth::{AuthMaterial, validate_admin_auth};
use crate::dashboard::validate_dashboard;

/// Dependencies injected into [`AdminState`] from the control plane.
pub struct AdminDependencies {
    /// Runtime config, reload, and whole-config rollback control.
    pub runtime: Arc<dyn RuntimeControl>,
    /// Read-only proxy listener and upstream health.
    pub proxy_status: Arc<dyn ProxyStatusProvider>,
    /// Blue/Green deployment manager and revision ledger.
    pub deployments: Arc<DeploymentManager>,
    /// Pre-shift and pre-promote slot health gate.
    pub health_checker: Arc<dyn SlotHealthChecker>,
    /// Certificate inventory.
    pub cert_store: Arc<dyn CertificateStore>,
    /// ACME issuance, renewal, and self-signed generation.
    pub acme: Arc<dyn AcmeAdminController>,
    /// Prometheus exposition handle.
    pub metrics: PrometheusHandle,
    /// Tamper-evident audit log.
    pub audit: Arc<VaelwayAuditLog>,
    /// Readiness flag toggled by the runtime once listeners are bound.
    pub ready: Arc<AtomicBool>,
    /// Process start timestamp used for admin uptime.
    pub started_at: OffsetDateTime,
}

impl fmt::Debug for AdminDependencies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminDependencies")
            .field("ready", &self.ready)
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

/// Shared state for the admin REST API and embedded dashboard.
pub struct AdminState {
    /// Serializes admin read/modify/apply operations and conditional writes.
    pub(crate) config_mutation: tokio::sync::Mutex<()>,
    /// Admin listener, auth, and metrics settings.
    pub config: AdminConfig,
    /// Embedded dashboard settings.
    pub dashboard: DashboardConfig,
    /// Runtime config, reload, and whole-config rollback control.
    pub runtime: Arc<dyn RuntimeControl>,
    /// Read-only proxy listener and upstream health.
    pub proxy_status: Arc<dyn ProxyStatusProvider>,
    /// Blue/Green deployment manager and revision ledger.
    pub deployments: Arc<DeploymentManager>,
    /// Pre-shift and pre-promote slot health gate.
    pub health_checker: Arc<dyn SlotHealthChecker>,
    /// Certificate inventory.
    pub cert_store: Arc<dyn CertificateStore>,
    /// ACME issuance, renewal, and self-signed generation.
    pub acme: Arc<dyn AcmeAdminController>,
    /// Prometheus exposition handle.
    pub metrics: PrometheusHandle,
    /// Tamper-evident audit log.
    pub audit: Arc<VaelwayAuditLog>,
    /// Readiness flag toggled by the runtime once listeners are bound.
    pub ready: Arc<AtomicBool>,
    /// Process start timestamp.
    pub started_at: OffsetDateTime,
    auth: AuthMaterial,
    pub(crate) sessions: crate::session::Sessions,
}

impl fmt::Debug for AdminState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminState")
            .field("config", &self.config)
            .field("dashboard", &self.dashboard)
            .field("ready", &self.ready)
            .field("started_at", &self.started_at)
            .field("auth_mode", &self.auth.mode())
            .finish_non_exhaustive()
    }
}

impl AdminState {
    /// Builds admin state after validating auth and dashboard settings.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Auth`] when authentication is required but missing or the `JWKS`
    /// document is invalid. Returns [`VaelwayError::Config`] when the dashboard or metrics path
    /// is invalid.
    pub fn try_new(
        config: AdminConfig,
        dashboard: DashboardConfig,
        deps: AdminDependencies,
    ) -> Result<Self, VaelwayError> {
        let auth = validate_admin_auth(&config)?;
        validate_dashboard(&dashboard, &config)?;
        Ok(Self {
            sessions: crate::session::Sessions::new(&config)?,
            config_mutation: tokio::sync::Mutex::new(()),
            config,
            dashboard,
            runtime: deps.runtime,
            proxy_status: deps.proxy_status,
            deployments: deps.deployments,
            health_checker: deps.health_checker,
            cert_store: deps.cert_store,
            acme: deps.acme,
            metrics: deps.metrics,
            audit: deps.audit,
            ready: deps.ready,
            started_at: deps.started_at,
            auth,
        })
    }

    pub(crate) const fn auth(&self) -> &AuthMaterial {
        &self.auth
    }
}
