//! Decoupled control-plane and data-plane trait contracts and shared DTOs.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::config::{
    AutoRollbackConfig, HttpRouteConfig, LbAlgorithm, ListenerProtocol, ServiceConfig, SlotConfig,
    TcpServiceConfig, UpstreamConfig, UpstreamProtocol, VaelwayConfig,
};
use crate::error::VaelwayError;

/// Configuration contribution emitted by a [`ConfigProvider`] (e.g., file, Docker, admin).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfigPatch {
    /// Human-readable provider identifier (e.g., `"file"`, `"docker"`, `"admin"`).
    pub source_name: String,
    /// Merge priority (file=100, docker=200, admin=300; higher wins).
    pub priority: u16,
    /// Partial JSON config object merged in ascending priority order.
    pub fragment: serde_json::Value,
    /// Discovered/declared L7 services contributed by this provider.
    pub services: BTreeMap<String, ServiceConfig>,
    /// Discovered/declared L7 HTTP routes contributed by this provider.
    pub routes: BTreeMap<String, HttpRouteConfig>,
    /// Discovered/declared L4 TCP services contributed by this provider.
    pub tcp_services: BTreeMap<String, TcpServiceConfig>,
    /// Additional domains requested for automated ACME issuance.
    pub acme_domains: Vec<String>,
}

impl ConfigPatch {
    /// Creates an empty [`ConfigPatch`] for `source_name` at `priority`.
    pub fn empty(source_name: impl Into<String>, priority: u16) -> Self {
        Self {
            source_name: source_name.into(),
            priority,
            fragment: serde_json::Value::Object(serde_json::Map::new()),
            services: BTreeMap::new(),
            routes: BTreeMap::new(),
            tcp_services: BTreeMap::new(),
            acme_domains: Vec::new(),
        }
    }
}

/// Health snapshot reported by a configuration provider or external vault backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealth {
    /// Provider name.
    pub name: String,
    /// Whether the provider is currently operating normally.
    pub healthy: bool,
    /// Whether the provider is running in a degraded fallback mode.
    pub degraded: bool,
    /// Optional status/error message.
    pub message: Option<String>,
    /// Timestamp of the last successful sync.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_sync: Option<OffsetDateTime>,
}

/// Pluggable configuration source feeding [`ConfigPatch`] updates into `vaelway-runtime`.
#[async_trait::async_trait]
pub trait ConfigProvider: Send + Sync {
    /// Unique provider name (e.g., `"file"`, `"docker"`).
    fn name(&self) -> &str;

    /// Performs the initial synchronous/async configuration load at startup.
    async fn initial_load(&self) -> Result<ConfigPatch, VaelwayError>;

    /// Watches for configuration changes and pushes patches onto `tx` until shutdown.
    async fn watch(&self, tx: tokio::sync::mpsc::Sender<ConfigPatch>) -> Result<(), VaelwayError>;

    /// Returns the provider's current health status.
    async fn health(&self) -> ProviderHealth;

    /// Gracefully stops background watchers.
    async fn shutdown(&self) -> Result<(), VaelwayError>;
}

/// Origin of a stored TLS certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertSource {
    /// Ephemeral self-signed fallback certificate.
    SelfSigned,
    /// Certificate signed by the local `neotales-x509` Dev CA.
    LocalCa,
    /// Certificate issued via ACME HTTP-01 challenge.
    AcmeHttp01,
    /// Certificate issued via ACME TLS-ALPN-01 challenge.
    AcmeTlsAlpn01,
    /// Certificate issued via ACME DNS-01 challenge.
    AcmeDns01,
    /// Static PEM file configured by the operator.
    Static,
    /// Manually imported certificate bundle.
    Imported,
    /// Certificate managed by a Vaelguard vault integration.
    Vaelguard,
}

/// Public metadata for a stored TLS certificate (safe to expose via Admin API).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertMetadata {
    /// Primary identifier (typically primary domain or certificate key ID).
    pub id: String,
    /// Subject Alternative Name (SAN) DNS/IP entries.
    pub domains: Vec<String>,
    /// Certificate issuer Common Name / Distinguished Name.
    pub issuer: String,
    /// Validity start timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// Validity expiration timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// Hex-encoded X.509 serial number.
    pub serial_hex: String,
    /// Issuance/origin source.
    pub source: CertSource,
    /// Whether the private key is encrypted at rest (e.g., via `neotales-age`).
    pub encrypted_at_rest: bool,
}

/// Full stored TLS certificate bundle including its PKCS#8 private key.
#[derive(Clone)]
pub struct StoredCertificate {
    /// Certificate metadata.
    pub metadata: CertMetadata,
    /// Leaf certificate followed by intermediate chain in PEM format.
    pub cert_chain_pem: String,
    /// PKCS#8 private key in PEM format (zeroized on drop).
    pub private_key_pem: Zeroizing<String>,
}

impl fmt::Debug for StoredCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCertificate")
            .field("metadata", &self.metadata)
            .field("cert_chain_pem_len", &self.cert_chain_pem.len())
            .field("private_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Change notification emitted by a [`CertificateStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CertStoreEvent {
    /// A certificate was inserted or updated.
    Upserted(CertMetadata),
    /// A certificate was deleted from the store.
    Deleted {
        /// Identifier of the deleted certificate.
        id: String,
    },
}

/// Persistent or in-memory TLS certificate store contract.
#[async_trait::async_trait]
pub trait CertificateStore: Send + Sync {
    /// Retrieves a certificate bundle by domain or certificate ID.
    async fn get(&self, domain_or_id: &str) -> Result<Option<StoredCertificate>, VaelwayError>;

    /// Stores or updates a certificate bundle, returning persisted metadata.
    async fn put(&self, cert: StoredCertificate) -> Result<CertMetadata, VaelwayError>;

    /// Deletes a certificate by domain or ID, returning `true` if it existed.
    async fn delete(&self, domain_or_id: &str) -> Result<bool, VaelwayError>;

    /// Lists metadata for all stored certificates.
    async fn list(&self) -> Result<Vec<CertMetadata>, VaelwayError>;

    /// Subscribes to certificate upsert/delete change notifications.
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<CertStoreEvent>;
}

/// Extension trait / adapter seam for future Vaelguard central KMS & automated vault rotation.
#[async_trait::async_trait]
pub trait VaelguardStore: CertificateStore {
    /// Requests out-of-band certificate rotation from the central vault.
    async fn request_rotation(
        &self,
        domain: &str,
        reason: &str,
    ) -> Result<CertMetadata, VaelwayError>;

    /// Checks connectivity and health of the remote Vaelguard vault.
    async fn vault_status(&self) -> Result<ProviderHealth, VaelwayError>;
}

/// Aggregated upstream health summary for a single deployment slot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotHealthSummary {
    /// Service name.
    pub service: String,
    /// Slot name.
    pub slot: String,
    /// Total configured upstreams in the slot.
    pub total_upstreams: usize,
    /// Number of currently healthy upstreams.
    pub healthy_upstreams: usize,
    /// Number of upstreams with an open circuit breaker.
    pub open_circuit_breakers: usize,
    /// Whether the slot satisfies the promotion health gate.
    pub healthy: bool,
}

/// Decouples `vaelway-deploy` pre-promotion health gating from `vaelway-proxy`.
#[async_trait::async_trait]
pub trait SlotHealthChecker: Send + Sync {
    /// Evaluates current health for `slot` within `service`.
    async fn check_slot_health(&self, service: &str, slot: &str) -> SlotHealthSummary;
}

/// Runtime status summary reported by `vaelway-proxy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRuntimeStatus {
    /// Currently active snapshot revision identifier.
    pub revision_id: String,
    /// Currently active snapshot generation.
    pub generation: u64,
    /// Proxy process start timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    /// Elapsed uptime in seconds.
    pub uptime_secs: u64,
    /// Active listener bind/connection statuses.
    pub listeners: Vec<ListenerStatus>,
    /// Total compiled L7 routes.
    pub total_routes: usize,
    /// Total compiled L7 services.
    pub total_services: usize,
    /// Total compiled L4 TCP services.
    pub total_tcp_services: usize,
}

/// Live status of a single bound listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerStatus {
    /// Listener name.
    pub name: String,
    /// Bound socket address.
    pub bind: SocketAddr,
    /// Protocol (`http`, `https`, `tcp`).
    pub protocol: ListenerProtocol,
    /// Whether TLS is active on this listener.
    pub tls: bool,
    /// Current active connections.
    pub active_connections: u64,
    /// Whether the listener accept loop is currently active.
    pub listening: bool,
}

/// Health report for an L7 service and all of its deployment slots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealthReport {
    /// Service name.
    pub name: String,
    /// Upstream wire protocol.
    pub protocol: UpstreamProtocol,
    /// Load-balancing algorithm.
    pub lb: LbAlgorithm,
    /// Per-slot health reports.
    pub slots: Vec<SlotStatusReport>,
}

/// Health report for a single deployment slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotStatusReport {
    /// Slot name.
    pub name: String,
    /// Authoritative slot traffic weight (`0..=100`).
    pub weight: u8,
    /// Slot generation counter.
    pub generation: u64,
    /// Per-upstream health states.
    pub upstreams: Vec<UpstreamHealthReport>,
}

/// Health and circuit-breaker report for a single upstream endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamHealthReport {
    /// Upstream `host:port` address.
    pub address: String,
    /// Whether the upstream is currently eligible for traffic.
    pub healthy: bool,
    /// Current active in-flight connections.
    pub active_connections: u64,
    /// Consecutive failure count.
    pub consecutive_failures: u32,
    /// Circuit-breaker state (`"closed"`, `"open"`, `"half_open"`).
    pub circuit_state: String,
    /// Most recent health/transport error message if unhealthy.
    pub last_error: Option<String>,
    /// Timestamp of the last active health probe.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_checked: Option<OffsetDateTime>,
}

/// Decouples `vaelway-admin` read-only status/health endpoints from `vaelway-proxy`.
#[async_trait::async_trait]
pub trait ProxyStatusProvider: Send + Sync {
    /// Returns current snapshot & listener runtime status.
    async fn snapshot_status(&self) -> ProxyRuntimeStatus;

    /// Returns detailed per-service, per-slot, and per-upstream health states.
    async fn upstream_health(&self) -> Vec<ServiceHealthReport>;
}

/// Shared ACME HTTP-01 challenge lookup interface implemented by `vaelway-tls` and queried by `vaelway-proxy`.
pub trait AcmeChallengeHandler: Send + Sync {
    /// Returns the `keyAuthorization` response for `token` if an HTTP-01 challenge is active.
    fn get_http01_key_authorization(&self, token: &str) -> Option<String>;
}

/// PEM certificate import; private key is redacted in all public representations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertImportRequest {
    /// Optional stable certificate identifier.
    pub id: Option<String>,
    /// Leaf certificate and intermediates.
    pub cert_chain_pem: String,
    /// Matching PEM private key.
    pub private_key_pem: crate::types::SecretString,
}

/// Decouples `vaelway-admin` certificate management endpoints from `vaelway-tls`.
#[async_trait::async_trait]
pub trait AcmeAdminController: Send + Sync {
    /// Validates, persists, and installs a manually supplied certificate.
    async fn import_certificate(
        &self,
        _request: CertImportRequest,
    ) -> Result<CertMetadata, VaelwayError> {
        Err(VaelwayError::Config(
            "certificate import is unavailable".into(),
        ))
    }

    /// Deletes a stored certificate and synchronizes the live resolver.
    async fn delete_certificate(&self, _id: &str) -> Result<bool, VaelwayError> {
        Err(VaelwayError::Config(
            "certificate deletion is unavailable".into(),
        ))
    }
    /// Issues (or re-issues) ACME certificates for `domains`.
    async fn issue_domains(&self, domains: Vec<String>) -> Result<Vec<CertMetadata>, VaelwayError>;

    /// Checks and renews certificates due for renewal (or all if `force` is `true`).
    async fn renew_all_due(&self, force: bool) -> Result<Vec<CertMetadata>, VaelwayError>;

    /// Generates a self-signed or Dev-CA certificate for `domains` valid for `days`.
    async fn generate_self_signed(
        &self,
        domains: Vec<String>,
        days: u32,
    ) -> Result<CertMetadata, VaelwayError>;
}

/// Decouples `vaelway-admin` config mutation/reload/rollback endpoints from `vaelway-runtime`.
#[async_trait::async_trait]
pub trait RuntimeControl: Send + Sync {
    /// Returns the currently active canonical configuration.
    async fn current_config(&self) -> VaelwayConfig;

    /// Validates and applies a new configuration, returning the created revision ID.
    async fn apply_config_patch(
        &self,
        actor: &str,
        reason: &str,
        new_config: VaelwayConfig,
    ) -> Result<String, VaelwayError>;

    /// Rolls back the whole proxy configuration to `revision_id`, returning the new revision ID.
    async fn rollback_config_revision(
        &self,
        actor: &str,
        revision_id: &str,
        reason: &str,
    ) -> Result<String, VaelwayError>;

    /// Triggers an immediate reload from file/`conf.d` providers, returning the revision ID.
    async fn trigger_reload(&self, actor: &str) -> Result<String, VaelwayError>;

    /// Returns current health status for all active configuration providers.
    async fn provider_health(&self) -> Vec<ProviderHealth>;
}

/// Lifecycle state of a service's Blue/Green deployment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentState {
    /// No explicit Blue/Green transitions recorded yet.
    #[default]
    Unconfigured,
    /// A candidate slot has been staged at weight `0`.
    Staged,
    /// Traffic shifted/promoted; auto-rollback watcher is monitoring error rates.
    Watching,
    /// Watch window completed cleanly or traffic settled without rollback.
    Stable,
    /// Deployment was rolled back (manually or via auto-rollback).
    RolledBack,
}

/// Live telemetry for an active auto-rollback watch window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeploymentWatchStatus {
    /// Watched service name.
    pub service: String,
    /// Newly promoted/shifted slot under observation.
    pub active_slot: Option<String>,
    /// UTC timestamp when the watch window completes.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub watch_until: Option<OffsetDateTime>,
    /// Configured `5xx`/error fraction threshold.
    pub error_rate_threshold: f64,
    /// Requests observed during the current watch window.
    pub total_requests: u64,
    /// `5xx` or upstream error responses observed during the current watch window.
    pub error_5xx: u64,
    /// Current consecutive failure streak.
    pub consecutive_failures: u32,
}

/// Read-only view of a service's current Blue/Green deployment state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceDeploymentView {
    /// Service name.
    pub service: String,
    /// Current lifecycle state.
    pub state: DeploymentState,
    /// Authoritative slot traffic weights (`0..=100`).
    pub weights: BTreeMap<String, u8>,
    /// Current slots and upstreams.
    pub slots: BTreeMap<String, SlotConfig>,
    /// Active auto-rollback watch metrics, if currently in [`DeploymentState::Watching`].
    pub watch: Option<DeploymentWatchStatus>,
    /// Most recent revision ID affecting this service.
    pub last_revision_id: Option<String>,
    /// Timestamp of the last deployment state update.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Category of an immutable ledger revision record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionKind {
    /// Initial startup snapshot revision.
    Initial,
    /// Full or patched config applied via Admin API.
    ConfigApply,
    /// File/`conf.d` reload applied.
    ConfigReload,
    /// New upstreams staged into a slot with weight `0`.
    ServiceStage,
    /// Slot weights shifted (canary split).
    ServiceShift,
    /// Target slot promoted to `100` weight.
    ServicePromote,
    /// Manual service-level rollback.
    ServiceRollback,
    /// Automated rollback triggered by the watch-window error gate.
    AutoRollback,
    /// Whole-proxy config rollback to a historical revision.
    ConfigRollback,
}

/// Append-only revision record persisted in `<state_dir>/ledger/deployments.jsonl`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RevisionRecord {
    /// Authoritative deployment state at this revision, including staged endpoint identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_snapshot: Option<serde_json::Value>,
    /// Monotonic revision identifier (e.g., `"rev-0001"`).
    pub revision_id: String,
    /// UTC timestamp when the revision was recorded.
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Revision event kind.
    pub kind: RevisionKind,
    /// Operator or subsystem actor (e.g., `"agent:deployer"`, `"auto_rollback"`).
    pub actor: String,
    /// Human-readable reason for the change.
    pub reason: String,
    /// Target service name for service-scoped transitions.
    pub service: Option<String>,
    /// Slot weights prior to this transition.
    pub previous_weights: Option<BTreeMap<String, u8>>,
    /// Slot weights after this transition.
    pub new_weights: Option<BTreeMap<String, u8>>,
    /// Optional redacted/canonical config snapshot JSON for config revisions.
    pub config_snapshot: Option<serde_json::Value>,
}

/// Request payload for `POST /api/v1/deployments/{service}/stage`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StageSlotRequest {
    /// Target slot name (e.g., `"green"`).
    pub slot: String,
    /// Upstreams assigned to the staged slot.
    pub upstreams: Vec<UpstreamConfig>,
    /// Optional actor override (falls back to authenticated principal).
    pub actor: Option<String>,
    /// Optional change reason.
    pub reason: Option<String>,
}

/// Request payload for `POST /api/v1/deployments/{service}/shift`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShiftWeightsRequest {
    /// Desired slot weights summing to `<= 100`.
    pub weights: BTreeMap<String, u8>,
    /// Bypass pre-shift health gate checks when `true`.
    pub force: bool,
    /// Optional actor override.
    pub actor: Option<String>,
    /// Optional change reason.
    pub reason: Option<String>,
    /// Optional per-transition auto-rollback override.
    pub auto_rollback: Option<AutoRollbackConfig>,
}

/// Request payload for `POST /api/v1/deployments/{service}/promote`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PromoteSlotRequest {
    /// Target slot to promote to weight `100` (other slots become `0`).
    pub slot: String,
    /// Bypass pre-promotion health gate checks when `true`.
    pub force: bool,
    /// Optional actor override.
    pub actor: Option<String>,
    /// Optional change reason.
    pub reason: Option<String>,
    /// Optional per-promotion auto-rollback override.
    pub auto_rollback: Option<AutoRollbackConfig>,
}

/// Request payload for `POST /api/v1/deployments/{service}/rollback` or whole-config rollback.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RollbackRequest {
    /// Optional specific historical revision ID to restore.
    pub revision_id: Option<String>,
    /// Optional actor override.
    pub actor: Option<String>,
    /// Optional rollback reason.
    pub reason: Option<String>,
}
