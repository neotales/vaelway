//! Unified runtime lifecycle and serialized control-plane mutations.
//!
//! Routes, upstreams, deployment state, TLS material and ACME settings are reloadable.
//! Listener definitions, admin/auth settings, provider connections, observability sinks, state
//! directory and certificate-store backend are startup-only; changing them requires a restart.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use vaelway_admin::{AdminDependencies, AdminServer, AdminState};
use vaelway_config::{ConfigLoader, FileConfigProvider, LoadOptions};
use vaelway_core::ip_lists::IpListRegistry;
use vaelway_core::traits::{
    CertificateStore, ConfigPatch, ConfigProvider, ListenerStatus, ProviderHealth, RevisionKind,
    RuntimeControl,
};
use vaelway_core::{RuntimeSnapshot, VaelwayConfig, VaelwayError};
use vaelway_deploy::{DeploymentEvent, DeploymentManager};
use vaelway_docker::DockerConfigProvider;
use vaelway_observability::{
    AccessLogger, LoggingGuard, OtlpSpanExporter, PrometheusHandle, VaelwayAuditLog, init_logging,
    install_prometheus_recorder,
};
use vaelway_proxy::{CompiledRouter, HealthRegistry, ProxyEngine};
use vaelway_tls::{AcmeChallengeRegistry, open_certificate_store};
use vaelx_audit_core::AuditOutcome;

use crate::certificates::Certificates;
use crate::ip_list_sync::IpListController;
use crate::merger::{ConfigMerger, overlay_deployments};

/// Inputs for a standalone server or an embedded/test runtime.
///
/// A file source takes precedence over `initial_config`. Programmatic configurations without
/// file inputs do not consult process environment variables. Logging defaults to disabled for
/// safe embedding; CLI `serve` should explicitly enable it.
#[derive(Default)]
pub struct RuntimeOptions {
    /// Primary configuration file.
    pub config_path: Option<PathBuf>,
    /// Direct configuration when no primary file is supplied.
    pub initial_config: Option<VaelwayConfig>,
    /// Optional fragment directory, in lexical merge order.
    pub conf_dir: Option<PathBuf>,
    /// Optional dotenv input.
    pub dotenv_path: Option<PathBuf>,
    /// Additional named configuration providers.
    pub extra_providers: Vec<Arc<dyn ConfigProvider>>,
    /// Override the configured certificate store.
    pub cert_store: Option<Arc<dyn CertificateStore>>,
    /// Install the process-global tracing subscriber.
    pub init_global_logging: bool,
}

impl fmt::Debug for RuntimeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeOptions")
            .field("config_path", &self.config_path)
            .field("initial_config", &self.initial_config)
            .field("conf_dir", &self.conf_dir)
            .field("dotenv_path", &self.dotenv_path)
            .field(
                "extra_providers",
                &self
                    .extra_providers
                    .iter()
                    .map(|p| p.name())
                    .collect::<Vec<_>>(),
            )
            .field(
                "cert_store",
                &self.cert_store.as_ref().map(|_| "<injected>"),
            )
            .field("init_global_logging", &self.init_global_logging)
            .finish()
    }
}

/// Startup entry point for the unified runtime.
#[derive(Debug)]
pub struct VaelwayRuntime;

/// Shared control-plane handle. Mutations validate and compile before publishing live traffic.
pub struct RuntimeHandle {
    merger: Mutex<ConfigMerger>,
    engine: Arc<ProxyEngine>,
    deployments: Arc<DeploymentManager>,
    certificates: Arc<Certificates>,
    jwks_cache: Arc<vaelway_tls::jwt::JwksCache>,
    ip_lists: Arc<IpListController>,
    providers: Vec<Arc<dyn ConfigProvider>>,
    file_options: Option<LoadOptions>,
    rejected: Mutex<BTreeMap<String, String>>,
    shutdown: watch::Receiver<bool>,
}

impl fmt::Debug for RuntimeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeHandle")
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

/// Live runtime ownership, bound addresses, and graceful-shutdown guard.
///
/// Call [`Self::shutdown`] to drain and flush. Dropping signals shutdown as a safety net, but
/// cannot await drains or guarantee log/exporter flushing.
pub struct RunningVaelway {
    handle: Arc<RuntimeHandle>,
    listeners: Vec<ListenerStatus>,
    admin_addr: Option<SocketAddr>,
    shutdown: watch::Sender<bool>,
    ready: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
    provider_tasks: Vec<JoinHandle<()>>,
    admin_task: Option<JoinHandle<Result<(), VaelwayError>>>,
    metrics: PrometheusHandle,
    audit: Arc<VaelwayAuditLog>,
    audited_rollbacks: Arc<Mutex<BTreeSet<String>>>,
    exporter: Arc<OtlpSpanExporter>,
    _logging: Option<LoggingGuard>,
}

impl fmt::Debug for RunningVaelway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningVaelway")
            .field("listeners", &self.listeners)
            .field("admin_addr", &self.admin_addr)
            .finish_non_exhaustive()
    }
}

impl VaelwayRuntime {
    /// Loads configuration, wires all subsystems, and returns only after all sockets are bound.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError`] when configuration loading/merging or
    /// validation fails, a provider reports an error, state/audit/log files
    /// cannot be opened, the certificate store cannot be opened, or a
    /// listener/admin socket cannot be bound. Call
    /// [`RunningVaelway::shutdown`] on the returned handle to drain and flush.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use vaelway_runtime::{RuntimeOptions, VaelwayRuntime};
    ///
    /// async fn example() {
    ///     let running = VaelwayRuntime::start(RuntimeOptions::default())
    ///         .await
    ///         .unwrap();
    ///     running.shutdown().await.unwrap();
    /// }
    /// ```
    pub async fn start(opts: RuntimeOptions) -> Result<RunningVaelway, VaelwayError> {
        Box::pin(Self::start_inner(opts)).await
    }

    #[allow(deprecated, clippy::too_many_lines)]
    async fn start_inner(opts: RuntimeOptions) -> Result<RunningVaelway, VaelwayError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let metrics = install_prometheus_recorder();
        metrics::counter!("vaelway_config_reloads_total").increment(0);
        metrics::counter!("vaelway_config_reload_errors_total").increment(0);
        let mut providers: Vec<Arc<dyn ConfigProvider>> = Vec::new();
        let file_options = if opts.config_path.is_some()
            || opts.conf_dir.is_some()
            || opts.dotenv_path.is_some()
        {
            Some(LoadOptions {
                main_file: opts.config_path,
                conf_dir: opts.conf_dir,
                dotenv_file: opts.dotenv_path,
                ..Default::default()
            })
        } else {
            None
        };
        let base = if file_options.is_some() {
            VaelwayConfig::default()
        } else {
            opts.initial_config.unwrap_or_default()
        };
        let mut merger = ConfigMerger::new(base);
        if let Some(options) = &file_options {
            let file = Arc::new(FileConfigProvider::new(options.clone()));
            merger.update(file.initial_load().await?);
            providers.push(file);
        }
        let config = merger.merge()?;
        if config.docker.enabled {
            let docker = Arc::new(DockerConfigProvider::new(config.docker.clone()));
            merger.update(docker.initial_load().await?);
            providers.push(docker);
        }
        let mut names: BTreeSet<_> = providers.iter().map(|p| p.name().to_owned()).collect();
        for provider in opts.extra_providers {
            if !names.insert(provider.name().to_owned()) {
                return Err(VaelwayError::Config(format!(
                    "duplicate provider '{}'",
                    provider.name()
                )));
            }
            merger.update(provider.initial_load().await?);
            providers.push(provider);
        }
        let mut cfg = merger.merge()?;
        cfg.validate().map_err(VaelwayError::Validation)?;
        tokio::fs::create_dir_all(&cfg.state_dir).await?;
        let logging = if opts.init_global_logging {
            Some(init_logging(&cfg.observability).map_err(|error| observability_error(&error))?)
        } else {
            None
        };
        let access = Arc::new(
            AccessLogger::from_config(&cfg.observability.access_log)
                .map_err(|error| observability_error(&error))?,
        );
        let audit_path = cfg
            .admin
            .audit_log_path
            .clone()
            .unwrap_or_else(|| cfg.state_dir.join("audit.jsonl"));
        let audit = Arc::new(
            VaelwayAuditLog::open(audit_path, "vaelway")
                .map_err(|error| observability_error(&error))?,
        );
        let store = match opts.cert_store {
            Some(store) => store,
            None => open_certificate_store(&cfg.tls.store)?,
        };
        let challenges = Arc::new(AcmeChallengeRegistry::new());
        let certificates = Arc::new(Certificates::new(&cfg, store, challenges.clone()).await?);
        let deployments = Arc::new(DeploymentManager::open(&cfg.state_dir)?);
        overlay_deployments(&mut cfg, &deployments);
        cfg.validate().map_err(VaelwayError::Validation)?;
        let mut snapshot = RuntimeSnapshot::compile("boot", 1, cfg.clone(), &BTreeMap::new())?;
        CompiledRouter::new(Arc::new(snapshot.clone()))?;
        deployments.sync_from_config(&cfg);
        set_slot_generations(&mut snapshot, &deployments);
        snapshot.revision_id = deployments
            .record_config_revision(RevisionKind::Initial, "runtime", "runtime startup", &cfg)?
            .revision_id;
        let snapshot = Arc::new(snapshot);
        let health = Arc::new(HealthRegistry::new(snapshot.clone()));
        let exporter = Arc::new(
            OtlpSpanExporter::new(&cfg.observability.otel)
                .map_err(|error| observability_error(&error))?,
        );
        let ip_lists = Arc::new(IpListController::new(&cfg.state_dir));
        ip_lists.sync_config(&cfg).await?;
        let jwks_cache = Arc::new(vaelway_tls::jwt::JwksCache::new(Some(
            cfg.state_dir.clone(),
        )));
        let engine = Arc::new(
            ProxyEngine::new(
                snapshot,
                certificates.resolver.clone(),
                health,
                Arc::new(deployments.recorder().clone()),
                challenges,
                access,
                exporter.clone(),
            )?
            .with_ip_lists(ip_lists.registry())
            .with_jwks_cache(jwks_cache.clone())
            .with_on_demand(certificates.on_demand.clone()),
        );
        let (shutdown, shutdown_rx) = watch::channel(false);
        let ready = Arc::new(AtomicBool::new(false));
        let handle = Arc::new(RuntimeHandle {
            merger: Mutex::new(merger),
            engine,
            deployments,
            certificates,
            jwks_cache,
            ip_lists,
            providers,
            file_options,
            rejected: Mutex::new(BTreeMap::new()),
            shutdown: shutdown_rx.clone(),
        });
        let audited_rollbacks = Arc::new(Mutex::new(
            handle
                .deployments
                .ledger()
                .list_revisions(None, None)
                .iter()
                .filter(|revision| revision.kind == RevisionKind::AutoRollback)
                .map(|revision| revision.revision_id.clone())
                .collect(),
        ));
        let mut running = RunningVaelway {
            handle,
            listeners: Vec::new(),
            admin_addr: None,
            shutdown,
            ready,
            tasks: Vec::new(),
            provider_tasks: Vec::new(),
            admin_task: None,
            metrics,
            audit,
            audited_rollbacks,
            exporter,
            _logging: logging,
        };
        if let Err(error) = running.bind(&cfg, shutdown_rx.clone()).await {
            let _ = running.shutdown().await;
            return Err(error);
        }
        running.spawn_workers(shutdown_rx);
        running.ready.store(true, Ordering::Release);
        Ok(running)
    }
}

impl RuntimeHandle {
    /// Returns the shared lock-free named IP list registry.
    pub fn ip_lists(&self) -> Arc<IpListRegistry> {
        self.ip_lists.registry()
    }

    fn check_running(&self) -> Result<(), VaelwayError> {
        if *self.shutdown.borrow() {
            Err(VaelwayError::Runtime("runtime is shutting down".into()))
        } else {
            Ok(())
        }
    }

    // Caller holds merger lock throughout: no provider/admin/event update can publish an
    // older snapshot over a newer one.
    async fn publish(
        &self,
        candidate: &ConfigMerger,
        kind: Option<RevisionKind>,
        actor: &str,
        reason: &str,
    ) -> Result<String, VaelwayError> {
        self.check_running()?;
        let current = self.engine.snapshot();
        let mut cfg = candidate.merge()?;
        cfg.preserve_redacted_secrets_from(&current.config);
        overlay_deployments(&mut cfg, &self.deployments);
        require_same_startup_settings(&current.config, &cfg)?;
        let mut snapshot = RuntimeSnapshot::compile(
            current.revision_id.clone(),
            current.generation.saturating_add(1),
            cfg.clone(),
            &BTreeMap::new(),
        )?;
        CompiledRouter::new(Arc::new(snapshot.clone()))?;
        let certificate_plan =
            if current.config.tls != cfg.tls || current.config.acme != cfg.acme || kind.is_some() {
                Some(self.certificates.prepare(&cfg).await?)
            } else {
                None
            };
        // Preflight ip_lists state dir / name validation before committing ledger state.
        self.ip_lists.sync_config(&cfg).await?;
        if let Some(kind) = kind {
            snapshot.revision_id = self
                .deployments
                .record_config_revision(kind, actor, reason, &cfg)?
                .revision_id;
        } else if let Some(revision) = self.deployments.ledger().latest_revision_id() {
            snapshot.revision_id = revision;
        }
        if let Some(plan) = certificate_plan {
            self.certificates.apply(plan).await;
        }
        self.deployments.sync_from_config(&cfg);
        set_slot_generations(&mut snapshot, &self.deployments);
        let revision = snapshot.revision_id.clone();
        self.engine.apply_snapshot(Arc::new(snapshot))?;
        Ok(revision)
    }

    async fn provider_patch(&self, mut patch: ConfigPatch) {
        let source = patch.source_name.clone();
        let mut merger = self.merger.lock().await;
        if source == "file"
            && let Some(options) = &self.file_options
        {
            // A queued watch notification must not undo a newer explicit reload. Re-read
            // under the same mutation lock used by trigger_reload rather than trusting an
            // older file patch that was buffered while an admin mutation was in flight.
            match ConfigLoader::load(options) {
                Ok(loaded) => patch = loaded.to_config_patch("file", 100),
                Err(error) => {
                    let error = VaelwayError::from(error);
                    self.rejected.lock().await.insert(source, error.to_string());
                    reload_error(&error);
                    return;
                }
            }
        }
        let mut candidate = merger.clone();
        candidate.update(patch);
        match self
            .publish(
                &candidate,
                Some(RevisionKind::ConfigReload),
                &source,
                "provider update",
            )
            .await
        {
            Ok(_) => {
                *merger = candidate;
                self.rejected.lock().await.remove(&source);
                metrics::counter!("vaelway_config_reloads_total").increment(1);
            }
            Err(error) => {
                self.rejected.lock().await.insert(source, error.to_string());
                reload_error(&error);
            }
        }
    }
}

#[async_trait::async_trait]
impl RuntimeControl for RuntimeHandle {
    async fn current_config(&self) -> VaelwayConfig {
        self.engine.snapshot().config.clone()
    }

    async fn apply_config_patch(
        &self,
        actor: &str,
        reason: &str,
        new_config: VaelwayConfig,
    ) -> Result<String, VaelwayError> {
        let mut merger = self.merger.lock().await;
        let mut candidate = merger.clone();
        candidate.override_config(new_config);
        let revision = self
            .publish(&candidate, Some(RevisionKind::ConfigApply), actor, reason)
            .await?;
        *merger = candidate;
        Ok(revision)
    }

    async fn rollback_config_revision(
        &self,
        actor: &str,
        revision_id: &str,
        reason: &str,
    ) -> Result<String, VaelwayError> {
        let mut merger = self.merger.lock().await;
        self.check_running()?;
        let current = self.engine.snapshot();
        let mut cfg = self.deployments.get_config_for_rollback(revision_id)?;
        cfg.preserve_redacted_secrets_from(&current.config);
        require_same_startup_settings(&current.config, &cfg)?;
        // Preflight all fallible runtime work before committing historical manager state.
        CompiledRouter::new(Arc::new(RuntimeSnapshot::compile(
            "rollback-preflight",
            current.generation + 1,
            cfg.clone(),
            &BTreeMap::new(),
        )?))?;
        let plan = self.certificates.prepare(&cfg).await?;
        // Preflight ip_lists dir/name check before mutating ledger state.
        self.ip_lists.sync_config(&cfg).await?;
        let (cfg, revision) =
            self.deployments
                .restore_from_revision(revision_id, &current.config, actor, reason)?;
        let mut snapshot = RuntimeSnapshot::compile(
            revision.revision_id.clone(),
            current.generation + 1,
            cfg.clone(),
            &BTreeMap::new(),
        )?;
        set_slot_generations(&mut snapshot, &self.deployments);
        self.certificates.apply(plan).await;
        self.engine.apply_snapshot(Arc::new(snapshot))?;
        let mut candidate = merger.clone();
        candidate.override_config(cfg);
        *merger = candidate;
        Ok(revision.revision_id)
    }

    async fn trigger_reload(&self, actor: &str) -> Result<String, VaelwayError> {
        let result = async {
            let mut merger = self.merger.lock().await;
            let mut candidate = merger.clone();
            if let Some(options) = &self.file_options {
                // initial_load() is cached: explicitly read disk for an immediate API reload.
                candidate.update(ConfigLoader::load(options)?.to_config_patch("file", 100));
            }
            let revision = self
                .publish(
                    &candidate,
                    Some(RevisionKind::ConfigReload),
                    actor,
                    "forced reload",
                )
                .await?;
            *merger = candidate;
            self.rejected.lock().await.remove("file");
            Ok(revision)
        }
        .await;
        match &result {
            Ok(_) => metrics::counter!("vaelway_config_reloads_total").increment(1),
            Err(error) => reload_error(error),
        }
        result
    }

    async fn provider_health(&self) -> Vec<ProviderHealth> {
        let rejected = self.rejected.lock().await.clone();
        let mut health = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let mut entry = provider.health().await;
            if let Some(error) = rejected.get(provider.name()) {
                entry.healthy = false;
                entry.degraded = true;
                entry.message = Some(error.clone());
            }
            health.push(entry);
        }
        health.sort_by(|a, b| a.name.cmp(&b.name));
        health
    }
}

impl RunningVaelway {
    /// Actual bound data-plane addresses (including OS-assigned ephemeral ports).
    pub fn listeners(&self) -> &[ListenerStatus] {
        &self.listeners
    }
    /// Actual bound admin address, if enabled.
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }
    /// Shared admin/config control contract.
    pub fn runtime_control(&self) -> Arc<dyn RuntimeControl> {
        self.handle.clone()
    }
    /// Shared authoritative deployment manager and ledger.
    pub fn deployments(&self) -> Arc<DeploymentManager> {
        self.handle.deployments.clone()
    }
    /// Shared certificate inventory.
    pub fn cert_store(&self) -> Arc<dyn CertificateStore> {
        self.handle.certificates.store.clone()
    }
    /// Process-global Prometheus exposition handle.
    pub fn metrics(&self) -> PrometheusHandle {
        self.metrics.clone()
    }
    /// Shared named IP allow/deny list registry.
    pub fn ip_lists(&self) -> Arc<IpListRegistry> {
        self.handle.ip_lists()
    }

    async fn bind(
        &mut self,
        cfg: &VaelwayConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), VaelwayError> {
        self.listeners = self.handle.engine.start_listeners(shutdown.clone()).await?;
        if cfg.admin.enabled {
            let state = Arc::new(
                AdminState::try_new(
                    cfg.admin.clone(),
                    cfg.dashboard.clone(),
                    AdminDependencies {
                        runtime: self.handle.clone(),
                        proxy_status: self.handle.engine.clone(),
                        deployments: self.handle.deployments.clone(),
                        health_checker: self.handle.engine.health.clone(),
                        cert_store: self.cert_store(),
                        acme: self.handle.certificates.clone(),
                        metrics: self.metrics.clone(),
                        audit: self.audit.clone(),
                        ready: self.ready.clone(),
                        started_at: OffsetDateTime::now_utc(),
                    },
                )?
                .with_ip_lists_and_ops(self.handle.ip_lists(), self.handle.ip_lists.clone())
                .with_jwks_cache(self.handle.jwks_cache.clone()),
            );
            let (addr, task) = AdminServer::start(state, shutdown).await?;
            self.admin_addr = Some(addr);
            self.admin_task = Some(task);
        }
        Ok(())
    }

    fn spawn_workers(&mut self, shutdown: watch::Receiver<bool>) {
        let (tx, mut rx) = mpsc::channel(64);
        for provider in &self.handle.providers {
            let provider = provider.clone();
            let tx = tx.clone();
            let handle = self.handle.clone();
            let mut stop = shutdown.clone();
            self.provider_tasks.push(tokio::spawn(async move {
                if *stop.borrow() {
                    let _ = provider.shutdown().await;
                    return;
                }
                let watcher = provider.watch(tx);
                tokio::pin!(watcher);
                let result = tokio::select! {
                    biased;
                    result = &mut watcher => result,
                    _ = stop.changed() => {
                        // Continue polling watch while shutdown waits for its completion.
                        let (shutdown_result, watch_result) = tokio::join!(provider.shutdown(), watcher);
                        shutdown_result.and(watch_result)
                    },
                };
                if let Err(error) = result {
                    handle.rejected.lock().await.insert(provider.name().to_owned(), error.to_string());
                    reload_error(&error);
                }
            }));
        }
        drop(tx);
        let handle = self.handle.clone();
        let mut stop = shutdown.clone();
        self.tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    patch = rx.recv() => match patch {
                        Some(patch) => handle.provider_patch(patch).await,
                        None => break,
                    }
                }
            }
        }));
        // FileConfigProvider rejects invalid syntax/semantics before sending a patch. Observe
        // those health transitions here as well so rejected edits still get ERROR + metrics.
        let handle = self.handle.clone();
        let mut stop = shutdown.clone();
        self.tasks.push(tokio::spawn(async move {
            let mut errors = BTreeMap::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    () = tokio::time::sleep(Duration::from_millis(50)) => {
                        for provider in &handle.providers {
                            let health = provider.health().await;
                            if health.healthy {
                                errors.remove(provider.name());
                            } else if errors.get(provider.name()) != Some(&health.message) {
                                    reload_error(&VaelwayError::Config(format!(
                                        "provider '{}' rejected reload: {}", provider.name(),
                                        health.message.as_deref().unwrap_or("unhealthy"),
                                    )));
                                    errors.insert(provider.name().to_owned(), health.message);
                            }
                        }
                    }
                }
            }
        }));
        let events = self
            .handle
            .deployments
            .subscribe()
            .expect("runtime owns default deployment event sender");
        let handle = self.handle.clone();
        let audit = self.audit.clone();
        let audited_rollbacks = self.audited_rollbacks.clone();
        let stop = shutdown.clone();
        self.tasks.push(tokio::spawn(async move {
            deployment_events(handle, audit, audited_rollbacks, events, stop).await;
        }));
        self.tasks.push(
            self.handle
                .deployments
                .clone()
                .spawn_auto_rollback_watcher(shutdown.clone()),
        );
        let certificates = self.handle.certificates.clone();
        let stop = shutdown.clone();
        self.tasks
            .push(tokio::spawn(async move { certificates.run(stop).await }));
        self.tasks
            .push(self.handle.certificates.spawn_store_sync(shutdown));
    }

    /// Signals all workers, drains listeners/admin, stops watchers, and flushes logs/traces.
    pub async fn shutdown(mut self) -> Result<(), VaelwayError> {
        self.ready.store(false, Ordering::Release);
        self.shutdown.send_replace(true);
        // Barrier against an in-flight config mutation before draining.
        drop(self.handle.merger.lock().await);
        let mut error = None;
        for provider in &self.handle.providers {
            match tokio::time::timeout(Duration::from_secs(6), provider.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    error.get_or_insert(err);
                }
                Err(_) => {
                    error.get_or_insert_with(|| {
                        VaelwayError::Runtime(format!(
                            "provider '{}' shutdown timed out",
                            provider.name()
                        ))
                    });
                }
            }
        }
        for mut task in self.provider_tasks.drain(..).chain(self.tasks.drain(..)) {
            match tokio::time::timeout(Duration::from_secs(6), &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::error!(%err, "background worker join failed");
                    error.get_or_insert_with(|| {
                        VaelwayError::Runtime(format!("background worker: {err}"))
                    });
                }
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    error.get_or_insert_with(|| {
                        VaelwayError::Runtime("background worker shutdown timed out".into())
                    });
                }
            }
        }
        if let Err(err) = self.handle.engine.wait_for_shutdown().await {
            error.get_or_insert(err);
        }
        self.handle.ip_lists.shutdown().await;
        if let Some(mut task) = self.admin_task.take() {
            match tokio::time::timeout(Duration::from_secs(15), &mut task).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(err))) => {
                    error.get_or_insert(err);
                }
                Ok(Err(err)) => {
                    error.get_or_insert_with(|| VaelwayError::Runtime(err.to_string()));
                }
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    error.get_or_insert_with(|| {
                        VaelwayError::Runtime("admin drain timed out".into())
                    });
                }
            }
        }
        self.exporter.shutdown().await;
        // The watcher may have committed a rollback just as shutdown won the event select.
        // Reconcile after all producers stopped, before flushing/shutting down the audit sink.
        if let Err(err) = audit_auto_rollbacks(
            &self.handle.deployments,
            &self.audit,
            &self.audited_rollbacks,
        )
        .await
        {
            error.get_or_insert(err);
        }
        if let Err(err) = self.audit.shutdown().await {
            error.get_or_insert_with(|| observability_error(&err));
        }
        error.map_or(Ok(()), Err)
    }
}

impl Drop for RunningVaelway {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        self.shutdown.send_replace(true);
    }
}

async fn deployment_events(
    handle: Arc<RuntimeHandle>,
    audit: Arc<VaelwayAuditLog>,
    audited: Arc<Mutex<BTreeSet<String>>>,
    mut events: broadcast::Receiver<DeploymentEvent>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            event = events.recv() => {
                match event {
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {},
                    Err(broadcast::error::RecvError::Closed) => break,
                }
                let merger = handle.merger.lock().await;
                if let Err(error) = handle.publish(&merger, None, "deployment", "deployment event").await {
                    reload_error(&error);
                }
                drop(merger);
                if let Err(error) = audit_auto_rollbacks(&handle.deployments, &audit, &audited).await {
                    tracing::error!(%error, "auto-rollback audit failed");
                }
            }
        }
    }
}

async fn audit_auto_rollbacks(
    deployments: &DeploymentManager,
    audit: &VaelwayAuditLog,
    audited: &Mutex<BTreeSet<String>>,
) -> Result<(), VaelwayError> {
    let mut audited = audited.lock().await;
    // Read the ledger as well as the broadcast: lag cannot lose auto-rollback audits.
    for revision in deployments
        .ledger()
        .list_revisions(None, None)
        .into_iter()
        .rev()
    {
        if revision.kind == RevisionKind::AutoRollback && !audited.contains(&revision.revision_id) {
            audit
                .record_mutation(
                    "deploy.auto_rollback",
                    Some("auto_rollback"),
                    None,
                    None,
                    AuditOutcome::Ok,
                    serde_json::json!({
                        "service": revision.service, "revision_id": revision.revision_id,
                        "reason": revision.reason, "weights": revision.new_weights,
                    }),
                )
                .await
                .map_err(|error| observability_error(&error))?;
            audited.insert(revision.revision_id);
        }
    }
    Ok(())
}

fn set_slot_generations(snapshot: &mut RuntimeSnapshot, manager: &DeploymentManager) {
    for (name, slots) in manager.slot_generations() {
        if let Some(service) = snapshot.services.get_mut(&name) {
            for (name, generation) in slots {
                if let Some(slot) = service.slots.get_mut(&name) {
                    slot.generation = generation;
                }
            }
        }
    }
}

fn require_same_startup_settings(
    current: &VaelwayConfig,
    next: &VaelwayConfig,
) -> Result<(), VaelwayError> {
    // `admin.oidc` is startup-only (included in the whole-admin comparison below).
    if current.listeners != next.listeners
        || current.admin.oidc != next.admin.oidc
        || current.admin != next.admin
        || current.dashboard != next.dashboard
        || current.docker != next.docker
        || current.state_dir != next.state_dir
        || current.observability != next.observability
        || current.tls.store != next.tls.store
    {
        return Err(VaelwayError::Config("listener, admin, Docker, state directory, observability or certificate-store changes require restart".into()));
    }
    Ok(())
}

fn observability_error(error: &vaelway_observability::ObservabilityError) -> VaelwayError {
    VaelwayError::Runtime(error.to_string())
}

fn reload_error(error: &VaelwayError) {
    metrics::counter!("vaelway_config_reload_errors_total").increment(1);
    tracing::error!(%error, "configuration update rejected; keeping last good snapshot");
}

/// Waits for SIGINT/Ctrl-C or Unix SIGTERM, then drains and flushes the runtime.
pub async fn run_until_signal(running: RunningVaelway) -> Result<(), VaelwayError> {
    #[cfg(unix)]
    let signal_result = async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    .await;
    #[cfg(not(unix))]
    let signal_result = tokio::signal::ctrl_c().await;
    let shutdown_result = running.shutdown().await;
    signal_result?;
    shutdown_result
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_reports_background_worker_panics() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = VaelwayConfig {
            state_dir: dir.path().join("state"),
            ..Default::default()
        };
        cfg.admin.enabled = false;
        cfg.tls.store = vaelway_core::config::CertStoreConfig::Memory;
        let mut running = VaelwayRuntime::start(RuntimeOptions {
            initial_config: Some(cfg),
            ..Default::default()
        })
        .await
        .unwrap();
        let task = tokio::spawn(async { panic!("injected worker failure") });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        running.tasks.push(task);
        let error = running.shutdown().await.unwrap_err().to_string();
        assert!(error.contains("injected worker failure"), "{error}");
    }
}
