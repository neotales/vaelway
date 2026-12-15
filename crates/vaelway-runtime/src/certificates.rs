//! Live certificate/ACME controller, shared by reloads and the admin API.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::sign::CertifiedKey;
use tokio::sync::{Mutex, broadcast, watch};
use tokio::task::JoinHandle;
use vaelway_core::VaelwayError;
use vaelway_core::config::{OnDemandTlsConfig, TlsConfig, VaelwayConfig};
use vaelway_core::traits::{AcmeAdminController, CertMetadata, CertificateStore};
use vaelway_tls::{
    AcmeChallengeRegistry, AcmeClient, AcmeManager, AcmeOnDemandIssuer, DevCa, DevCaOnDemandIssuer,
    DynamicCertResolver, OnDemandController, OnDemandIssuer,
};

#[derive(Clone)]
pub(crate) struct PlanOnDemand {
    config: OnDemandTlsConfig,
    issuer: Arc<dyn OnDemandIssuer>,
    allow_local: bool,
    custom_ca_pem: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for PlanOnDemand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanOnDemand")
            .field("config", &self.config)
            .field("allow_local", &self.allow_local)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CertificatePlan {
    manager: Arc<AcmeManager>,
    enabled: bool,
    interval: Duration,
    tls: TlsConfig,
    prepared: Arc<DynamicCertResolver>,
    on_demand: Option<PlanOnDemand>,
}

pub(crate) struct Certificates {
    current: ArcSwap<AcmeManager>,
    plans: watch::Sender<CertificatePlan>,
    pub(crate) resolver: Arc<DynamicCertResolver>,
    pub(crate) on_demand: Arc<OnDemandController>,
    pub(crate) store: Arc<dyn CertificateStore>,
    challenges: Arc<AcmeChallengeRegistry>,
    sync: Mutex<()>,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates")
            .field("resolver", &self.resolver)
            .finish_non_exhaustive()
    }
}

impl Certificates {
    pub(crate) async fn new(
        cfg: &VaelwayConfig,
        store: Arc<dyn CertificateStore>,
        challenges: Arc<AcmeChallengeRegistry>,
    ) -> Result<Self, VaelwayError> {
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        resolver.sync_from_store(store.as_ref()).await?;
        resolver.load_static_certs(&cfg.tls.static_certs)?;
        ensure_fallback(&cfg.tls, &resolver, None)?;
        let plan = make_plan(cfg, &store, &resolver, &challenges)?;
        let (plans, _) = watch::channel(plan.clone());
        let on_demand = Arc::new(OnDemandController::new(resolver.clone(), store.clone()));
        if let Some(od) = &plan.on_demand {
            on_demand.configure(
                od.config.clone(),
                od.issuer.clone(),
                od.custom_ca_pem.as_deref(),
                od.allow_local,
            )?;
        }
        Ok(Self {
            current: ArcSwap::from(plan.manager),
            plans,
            resolver,
            on_demand,
            store,
            challenges,
            sync: Mutex::new(()),
        })
    }

    pub(crate) async fn prepare(
        &self,
        cfg: &VaelwayConfig,
    ) -> Result<CertificatePlan, VaelwayError> {
        // Preflight file parsing and mTLS construction before publishing anything.
        let scratch = Arc::new(DynamicCertResolver::new_ring());
        scratch.sync_from_store(self.store.as_ref()).await?;
        scratch.load_static_certs(&cfg.tls.static_certs)?;
        ensure_fallback(&cfg.tls, &scratch, self.resolver.fallback_cert())?;
        scratch.build_server_config(&cfg.tls, cfg.acme.enabled)?;
        let mut plan = make_plan(cfg, &self.store, &self.resolver, &self.challenges)?;
        plan.prepared = scratch;
        Ok(plan)
    }

    pub(crate) async fn apply(&self, plan: CertificatePlan) {
        let _sync = self.sync.lock().await;
        self.resolver.install_prepared_certificates(&plan.prepared);
        self.current.store(plan.manager.clone());
        self.sync_on_demand(&plan);
        self.plans.send_replace(plan);
    }

    fn sync_on_demand(&self, plan: &CertificatePlan) {
        match &plan.on_demand {
            Some(od) => {
                if let Err(error) = self.on_demand.configure(
                    od.config.clone(),
                    od.issuer.clone(),
                    od.custom_ca_pem.as_deref(),
                    od.allow_local,
                ) {
                    tracing::error!(%error, "failed to activate on-demand TLS; disabling it");
                    self.on_demand.disable();
                }
            }
            None => self.on_demand.disable(),
        }
    }

    async fn sync_store(&self) -> Result<(), VaelwayError> {
        let plan = self.plans.borrow().clone();
        let scratch = DynamicCertResolver::new_ring();
        scratch.sync_from_store(self.store.as_ref()).await?;
        scratch.load_static_certs(&plan.tls.static_certs)?;
        ensure_fallback(&plan.tls, &scratch, self.resolver.fallback_cert())?;
        self.resolver.install_prepared_certificates(&scratch);
        Ok(())
    }

    fn import_controller(&self) -> AcmeManager {
        // Validate/persist against a scratch resolver: publishing store-only state
        // to the live resolver would temporarily erase configured static certificates.
        AcmeManager::new(
            vaelway_core::config::AcmeConfig::default(),
            None,
            self.store.clone(),
            Arc::new(DynamicCertResolver::new_ring()),
            None,
        )
    }

    pub(crate) fn spawn_store_sync(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let certificates = self.clone();
        let mut events = self.store.subscribe();
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    event = events.recv() => {
                        if matches!(event, Err(broadcast::error::RecvError::Closed)) { break; }
                        let _sync = certificates.sync.lock().await;
                         let result = certificates.sync_store().await;
                        if let Err(error) = result {
                            tracing::error!(%error, "certificate store synchronization failed");
                        }
                    }
                }
            }
        })
    }

    pub(crate) async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut plans = self.plans.subscribe();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let plan = plans.borrow_and_update().clone();
            // A new configuration immediately issues missing domains; network work never holds
            // the runtime mutation lock, and shutdown/reconfiguration cancels in-flight issuance.
            let renew = async {
                if let Err(error) = plan.manager.refresh_expiry_metrics().await {
                    tracing::error!(%error, "certificate expiry sync failed");
                }
                if plan.enabled
                    && let Err(error) = plan.manager.renew_all_due(false).await
                {
                    tracing::error!(%error, "ACME renewal failed");
                }
                tokio::time::sleep(plan.interval).await;
            };
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = plans.changed() => {},
                () = renew => {},
            }
        }
    }
}

fn make_plan(
    cfg: &VaelwayConfig,
    store: &Arc<dyn CertificateStore>,
    resolver: &Arc<DynamicCertResolver>,
    challenges: &Arc<AcmeChallengeRegistry>,
) -> Result<CertificatePlan, VaelwayError> {
    let dev_ca = if cfg.tls.dev_ca.enabled {
        Some(Arc::new(DevCa::load_or_create(
            cfg.state_dir.join("dev-ca"),
            &cfg.tls.dev_ca,
        )?))
    } else {
        None
    };
    let client = if cfg.acme.enabled {
        Some(Arc::new(AcmeClient::new(
            cfg.acme.clone(),
            cfg.state_dir.join("acme"),
            challenges.clone(),
            resolver.clone(),
        )?))
    } else {
        None
    };
    let on_demand = cfg
        .acme
        .on_demand
        .clone()
        .filter(|od| od.enabled)
        .and_then(|od_config| {
            if cfg.acme.enabled
                && let Some(client) = &client
            {
                Some(PlanOnDemand {
                    config: od_config,
                    issuer: Arc::new(AcmeOnDemandIssuer::new(client.clone())),
                    allow_local: false,
                    custom_ca_pem: cfg.acme.custom_ca_pem.clone(),
                })
            } else if cfg.tls.dev_ca.enabled
                && let Some(dev_ca) = &dev_ca
            {
                Some(PlanOnDemand {
                    config: od_config,
                    issuer: Arc::new(DevCaOnDemandIssuer::new(dev_ca.clone())),
                    allow_local: true,
                    custom_ca_pem: cfg.acme.custom_ca_pem.clone(),
                })
            } else {
                None
            }
        });
    Ok(CertificatePlan {
        manager: Arc::new(AcmeManager::new(
            cfg.acme.clone(),
            client,
            store.clone(),
            resolver.clone(),
            dev_ca,
        )),
        on_demand,
        enabled: cfg.acme.enabled,
        tls: cfg.tls.clone(),
        prepared: resolver.clone(),
        interval: cfg
            .acme
            .check_interval
            .as_duration()
            .max(Duration::from_secs(1)),
    })
}

fn ensure_fallback(
    cfg: &TlsConfig,
    resolver: &DynamicCertResolver,
    existing: Option<Arc<CertifiedKey>>,
) -> Result<(), VaelwayError> {
    if cfg.fallback_self_signed {
        if let Some(cert) = existing {
            resolver.set_fallback(Some(cert))?;
        } else {
            let cert = DevCa::generate_self_signed(&["localhost".into(), "127.0.0.1".into()], 30)?;
            resolver.set_fallback_from_stored(&cert)?;
        }
    } else {
        resolver.set_fallback(None)?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl AcmeAdminController for Certificates {
    async fn import_certificate(
        &self,
        request: vaelway_core::traits::CertImportRequest,
    ) -> Result<CertMetadata, VaelwayError> {
        let _sync = self.sync.lock().await;
        let metadata = self.import_controller().import_certificate(request).await?;
        self.sync_store().await?;
        Ok(metadata)
    }

    async fn delete_certificate(&self, id: &str) -> Result<bool, VaelwayError> {
        let _sync = self.sync.lock().await;
        let deleted = self.import_controller().delete_certificate(id).await?;
        if deleted {
            self.sync_store().await?;
        }
        Ok(deleted)
    }
    async fn issue_domains(&self, domains: Vec<String>) -> Result<Vec<CertMetadata>, VaelwayError> {
        self.current.load_full().issue_domains(domains).await
    }
    async fn renew_all_due(&self, force: bool) -> Result<Vec<CertMetadata>, VaelwayError> {
        self.current.load_full().renew_all_due(force).await
    }
    async fn generate_self_signed(
        &self,
        domains: Vec<String>,
        days: u32,
    ) -> Result<CertMetadata, VaelwayError> {
        self.current
            .load_full()
            .generate_self_signed(domains, days)
            .await
    }
}
