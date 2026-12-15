//! Shared admin server state.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use time::OffsetDateTime;
use vaelway_core::config::{AdminConfig, DashboardConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::ip_lists::{ApiIpEntry, IpListRegistry, IpListSourceKind, IpListStatus};
use vaelway_core::ip_matcher::normalize_ip_net;
use vaelway_core::ipnet::IpNet;
use vaelway_core::traits::{
    AcmeAdminController, CertificateStore, ProxyStatusProvider, RuntimeControl, SlotHealthChecker,
};
use vaelway_core::types::ConfigDuration;
use vaelway_deploy::DeploymentManager;
use vaelway_observability::{PrometheusHandle, VaelwayAuditLog};

use vaelway_tls::jwt::JwksCache;

use crate::auth::{AuthMaterial, validate_admin_auth_with_cache};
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

/// Control-plane operations for dynamic API IP lists and on-demand feed refreshes.
pub trait IpListAdminOps: Send + Sync {
    /// Adds or replaces an entry in an `api` IP list.
    fn add_entry<'a>(
        &'a self,
        name: &'a str,
        cidr: IpNet,
        ttl: Option<ConfigDuration>,
        reason: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<ApiIpEntry, VaelwayError>> + Send + 'a>>;

    /// Removes an entry from an `api` IP list, returning `true` if it existed.
    fn remove_entry<'a>(
        &'a self,
        name: &'a str,
        cidr: IpNet,
    ) -> Pin<Box<dyn Future<Output = Result<bool, VaelwayError>> + Send + 'a>>;

    /// Triggers an immediate refresh of a `file` or `http` IP list.
    fn refresh<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<IpListStatus, VaelwayError>> + Send + 'a>>;
}

struct InMemoryIpListAdminOps {
    registry: Arc<IpListRegistry>,
}

impl IpListAdminOps for InMemoryIpListAdminOps {
    fn add_entry<'a>(
        &'a self,
        name: &'a str,
        cidr: IpNet,
        ttl: Option<ConfigDuration>,
        reason: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<ApiIpEntry, VaelwayError>> + Send + 'a>> {
        Box::pin(async move {
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let expires_at = ttl.map(|d| {
                now.saturating_add(i64::try_from(d.as_duration().as_secs()).unwrap_or(i64::MAX))
            });
            let entry = ApiIpEntry {
                cidr: normalize_ip_net(cidr),
                added_at: now,
                expires_at,
                reason,
            };
            self.registry.add_api_entry(name, entry.clone())?;
            Ok(entry)
        })
    }

    fn remove_entry<'a>(
        &'a self,
        name: &'a str,
        cidr: IpNet,
    ) -> Pin<Box<dyn Future<Output = Result<bool, VaelwayError>> + Send + 'a>> {
        Box::pin(async move { self.registry.remove_api_entry(name, cidr) })
    }

    fn refresh<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<IpListStatus, VaelwayError>> + Send + 'a>> {
        Box::pin(async move {
            let status = self
                .registry
                .status(name)
                .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))?;
            if matches!(
                status.source,
                IpListSourceKind::Inline | IpListSourceKind::Api
            ) {
                return Err(VaelwayError::Conflict(format!(
                    "ip_list '{name}' with source {:?} does not support refresh",
                    status.source
                )));
            }
            Ok(status)
        })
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
    /// Shared named IP allow/deny list registry.
    pub ip_lists: Arc<IpListRegistry>,
    /// Operations for dynamic API bans and on-demand list refreshes.
    pub ip_list_ops: Arc<dyn IpListAdminOps>,
    auth: AuthMaterial,
    pub(crate) oidc_client: Arc<vaelway_tls::oidc::OidcClient>,
    oidc_client_explicit: bool,
    jwks_cache: Arc<JwksCache>,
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
        let jwks_cache = Arc::new(JwksCache::new(None));
        let oidc_client = Arc::new(vaelway_tls::oidc::OidcClient::new(jwks_cache.clone()));
        let auth = validate_admin_auth_with_cache(&config, jwks_cache.clone())?;
        validate_dashboard(&dashboard, &config)?;
        let ip_lists = Arc::new(IpListRegistry::new());
        let ip_list_ops: Arc<dyn IpListAdminOps> = Arc::new(InMemoryIpListAdminOps {
            registry: ip_lists.clone(),
        });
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
            ip_lists,
            ip_list_ops,
            auth,
            oidc_client,
            oidc_client_explicit: false,
            jwks_cache,
        })
    }

    /// Replaces the shared JWKS cache backing `admin.jwt` verification and
    /// rebuilds the auth material against it. Called by the runtime with the
    /// `<state_dir>/jwks/`-backed cache shared with the proxy data plane.
    ///
    /// If an OIDC client was explicitly injected with [`Self::with_oidc_client`],
    /// it is preserved verbatim (only the JWKS cache and auth material are
    /// updated); otherwise the default OIDC client is rebuilt against `cache`.
    /// Call `with_oidc_client(custom).with_jwks_cache(cache)` to keep `custom`.
    #[must_use]
    pub fn with_jwks_cache(mut self, cache: Arc<JwksCache>) -> Self {
        // Validation is cache-independent and already passed in `try_new`;
        // on the unreachable error path keep the existing auth material.
        match validate_admin_auth_with_cache(&self.config, cache.clone()) {
            Ok(auth) => {
                self.auth = auth;
                if !self.oidc_client_explicit {
                    self.oidc_client = Arc::new(vaelway_tls::oidc::OidcClient::new(cache.clone()));
                }
                self.jwks_cache = cache;
            }
            Err(err) => {
                tracing::error!(%err, "failed to rebuild admin auth with shared JWKS cache");
            }
        }
        self
    }

    /// Replaces the shared OIDC client (e.g. one sharing the runtime JWKS cache).
    ///
    /// Marks the client as explicitly injected: a later
    /// [`Self::with_jwks_cache`] will not silently discard it.
    #[must_use]
    pub fn with_oidc_client(mut self, client: Arc<vaelway_tls::oidc::OidcClient>) -> Self {
        self.oidc_client = client;
        self.oidc_client_explicit = true;
        self
    }

    /// Returns the shared OIDC client.
    #[must_use]
    pub fn oidc_client(&self) -> Arc<vaelway_tls::oidc::OidcClient> {
        self.oidc_client.clone()
    }

    /// Returns the shared JWKS cache.
    #[must_use]
    pub fn jwks_cache(&self) -> Arc<JwksCache> {
        self.jwks_cache.clone()
    }

    /// Replaces the shared [`IpListRegistry`] and sets an in-memory [`IpListAdminOps`] adapter.
    #[must_use]
    pub fn with_ip_lists(mut self, ip_lists: Arc<IpListRegistry>) -> Self {
        self.ip_list_ops = Arc::new(InMemoryIpListAdminOps {
            registry: ip_lists.clone(),
        });
        self.ip_lists = ip_lists;
        self
    }

    /// Replaces the [`IpListAdminOps`] controller used by `/api/v1/ip-lists/*` mutations.
    #[must_use]
    pub fn with_ip_list_ops(mut self, ops: Arc<dyn IpListAdminOps>) -> Self {
        self.ip_list_ops = ops;
        self
    }

    /// Wires both the shared [`IpListRegistry`] and persistent [`IpListAdminOps`] controller.
    #[must_use]
    pub fn with_ip_lists_and_ops(
        mut self,
        ip_lists: Arc<IpListRegistry>,
        ops: Arc<dyn IpListAdminOps>,
    ) -> Self {
        self.ip_lists = ip_lists;
        self.ip_list_ops = ops;
        self
    }

    pub(crate) const fn auth(&self) -> &AuthMaterial {
        &self.auth
    }
}
