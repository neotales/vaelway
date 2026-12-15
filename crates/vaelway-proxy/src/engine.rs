//! Listener lifecycle and atomic routing snapshots.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use arc_swap::ArcSwap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use vaelway_core::config::ListenerProtocol;
use vaelway_core::error::VaelwayError;
use vaelway_core::ip_lists::IpListRegistry;
use vaelway_core::snapshot::{CompiledListener, RuntimeSnapshot};
use vaelway_core::traits::{
    AcmeChallengeHandler, ListenerStatus, ProxyRuntimeStatus, ProxyStatusProvider,
    ServiceHealthReport,
};
use vaelway_deploy::SlotOutcomeRecorder;
use vaelway_observability::{AccessLogger, OtlpSpanExporter};
use vaelway_tls::{DynamicCertResolver, OnDemandController};

use crate::health::HealthRegistry;
use crate::l7::{CompiledRouter, Middleware};

#[derive(Debug)]
struct ListenerState {
    config: CompiledListener,
    bind: std::net::SocketAddr,
    /// Precomputed `Alt-Svc` value for this listener (once at startup).
    alt_svc: Option<String>,
    active: AtomicU64,
    listening: std::sync::atomic::AtomicBool,
}

/// Shared data-plane engine with snapshot-bound L7 routing and live TLS resolution.
pub(crate) struct ActiveGeneration {
    pub(crate) snapshot: Arc<RuntimeSnapshot>,
    pub(crate) router: CompiledRouter,
    pub(crate) health: Arc<HealthRegistry>,
    pub(crate) clients: crate::l7::ClientPool,
    pub(crate) mirrors: crate::mirror::MirrorDispatcher,
    pub(crate) l4_tls: tokio::sync::OnceCell<TlsAcceptor>,
    pub(crate) postgres_tls: tokio::sync::OnceCell<TlsAcceptor>,
    l7_tls: tokio::sync::OnceCell<TlsAcceptor>,
    l7_h2_tls: tokio::sync::OnceCell<TlsAcceptor>,
    l7_tls_config: tokio::sync::OnceCell<Arc<rustls::ServerConfig>>,
    l7_h2_tls_config: tokio::sync::OnceCell<Arc<rustls::ServerConfig>>,
}

impl ActiveGeneration {
    pub(crate) fn new(
        snapshot: Arc<RuntimeSnapshot>,
        router: CompiledRouter,
        health: Arc<HealthRegistry>,
    ) -> Self {
        let clients = crate::l7::ClientPool::new(&snapshot);
        let mirrors = crate::mirror::MirrorDispatcher::new(&snapshot);
        Self {
            snapshot,
            router,
            health,
            clients,
            mirrors,
            l4_tls: tokio::sync::OnceCell::new(),
            postgres_tls: tokio::sync::OnceCell::new(),
            l7_tls: tokio::sync::OnceCell::new(),
            l7_h2_tls: tokio::sync::OnceCell::new(),
            l7_tls_config: tokio::sync::OnceCell::new(),
            l7_h2_tls_config: tokio::sync::OnceCell::new(),
        }
    }
}

/// Shared data-plane engine with one atomic publication boundary.
pub struct ProxyEngine {
    pub(crate) active: ArcSwap<ActiveGeneration>,
    /// Dynamic TLS certificate resolver.
    pub resolver: Arc<DynamicCertResolver>,
    /// Shared health checker.
    pub health: Arc<HealthRegistry>,
    /// Deployment outcome recorder.
    pub outcomes: Arc<SlotOutcomeRecorder>,
    pub(crate) ip_lists: Arc<IpListRegistry>,
    pub(crate) acme: Arc<dyn AcmeChallengeHandler>,
    pub(crate) access: Arc<AccessLogger>,
    pub(crate) exporter: Arc<OtlpSpanExporter>,
    pub(crate) middleware: Middleware,
    /// Shared OIDC client (same JWKS cache as route JWT verification).
    pub oidc: Arc<vaelway_tls::oidc::OidcClient>,
    oidc_explicit: bool,
    pub(crate) on_demand: Option<Arc<OnDemandController>>,
    started_at: OffsetDateTime,
    started: Instant,
    listeners: Mutex<Vec<Arc<ListenerState>>>,
    udp_addrs: Mutex<std::collections::BTreeMap<String, std::net::SocketAddr>>,
    h3_endpoints: Mutex<std::collections::BTreeMap<String, (quinn::Endpoint, CompiledListener)>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    tunnels: Mutex<Vec<JoinHandle<()>>>,
    shutdown: Mutex<Option<watch::Receiver<bool>>>,
    apply_lock: Mutex<()>,
}
impl fmt::Debug for ProxyEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEngine")
            .field("generation", &self.active.load().snapshot.generation)
            .finish_non_exhaustive()
    }
}

impl ProxyEngine {
    /// Constructs an engine without binding sockets.
    ///
    /// # Errors
    /// Returns routing compilation errors.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::collections::BTreeMap;
    /// use std::sync::Arc;
    ///
    /// use vaelway_core::{RuntimeSnapshot, VaelwayConfig};
    /// use vaelway_deploy::SlotOutcomeRecorder;
    /// use vaelway_observability::{AccessLogger, OtlpSpanExporter};
    /// use vaelway_proxy::{HealthRegistry, ProxyEngine};
    /// use vaelway_tls::{AcmeChallengeRegistry, DynamicCertResolver};
    ///
    /// let snapshot = Arc::new(
    ///     RuntimeSnapshot::compile("doc", 1, VaelwayConfig::default(), &BTreeMap::new()).unwrap(),
    /// );
    /// let engine = ProxyEngine::new(
    ///     snapshot.clone(),
    ///     Arc::new(DynamicCertResolver::new_ring()),
    ///     Arc::new(HealthRegistry::new(snapshot)),
    ///     Arc::new(SlotOutcomeRecorder::new()),
    ///     Arc::new(AcmeChallengeRegistry::new()),
    ///     Arc::new(AccessLogger::noop()),
    ///     Arc::new(OtlpSpanExporter::disabled()),
    /// )
    /// .unwrap();
    /// let _ = engine.oidc_client();
    /// ```
    pub fn new(
        snapshot: Arc<RuntimeSnapshot>,
        resolver: Arc<DynamicCertResolver>,
        health: Arc<HealthRegistry>,
        outcomes: Arc<SlotOutcomeRecorder>,
        acme: Arc<dyn AcmeChallengeHandler>,
        access: Arc<AccessLogger>,
        exporter: Arc<OtlpSpanExporter>,
    ) -> Result<Self, VaelwayError> {
        crate::install_ring();
        let router = CompiledRouter::new(snapshot.clone())?;
        let oidc = Arc::new(vaelway_tls::oidc::OidcClient::default());
        Ok(Self {
            active: ArcSwap::from_pointee(ActiveGeneration::new(
                snapshot.clone(),
                router,
                Arc::new(health.fork(snapshot)),
            )),
            resolver,
            health,
            outcomes,
            ip_lists: Arc::new(IpListRegistry::new()),
            acme,
            access,
            exporter,
            middleware: Middleware::new_with_oidc(
                Arc::new(vaelway_tls::jwt::JwksCache::new(None)),
                oidc.clone(),
            ),
            oidc,
            oidc_explicit: false,
            on_demand: None,
            started_at: OffsetDateTime::now_utc(),
            started: Instant::now(),
            listeners: Mutex::new(Vec::new()),
            udp_addrs: Mutex::new(std::collections::BTreeMap::new()),
            h3_endpoints: Mutex::new(std::collections::BTreeMap::new()),
            workers: Mutex::new(Vec::new()),
            tunnels: Mutex::new(Vec::new()),
            shutdown: Mutex::new(None),
            apply_lock: Mutex::new(()),
        })
    }

    /// Attaches an on-demand TLS controller, enabling the `LazyConfigAcceptor`
    /// cold-SNI path. [`Self::new`] remains unchanged and zero-overhead.
    #[must_use]
    pub fn with_on_demand(mut self, ctrl: Arc<OnDemandController>) -> Self {
        let hook_ctrl = Arc::clone(&ctrl);
        self.resolver
            .set_prewarm_hook(Some(Arc::new(move |sni| hook_ctrl.try_prewarm(sni))));
        self.on_demand = Some(ctrl);
        self
    }

    /// Actual bound UDP addresses for HTTP/3-enabled listeners, by name.
    #[must_use]
    pub fn listener_udp_addrs(&self) -> std::collections::BTreeMap<String, std::net::SocketAddr> {
        self.udp_addrs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the attached on-demand TLS controller, if any.
    #[must_use]
    pub fn on_demand_controller(&self) -> Option<Arc<OnDemandController>> {
        self.on_demand.clone()
    }

    /// Replaces the shared [`IpListRegistry`] before starting listeners.
    #[must_use]
    pub fn with_ip_lists(mut self, ip_lists: Arc<IpListRegistry>) -> Self {
        self.ip_lists = ip_lists;
        self
    }

    /// Replaces the shared JWKS cache used by route `jwt_auth` verification.
    /// [`Self::new`] remains backward-compatible with an in-memory cache.
    ///
    /// If an OIDC client was explicitly injected with
    /// [`Self::with_oidc_client`], it is preserved verbatim in both this
    /// engine and the middleware; otherwise the default OIDC client is
    /// rebuilt against `cache`. Call
    /// `with_oidc_client(custom).with_jwks_cache(cache)` to keep `custom`.
    #[must_use]
    pub fn with_jwks_cache(mut self, cache: Arc<vaelway_tls::jwt::JwksCache>) -> Self {
        if !self.oidc_explicit {
            self.oidc = Arc::new(vaelway_tls::oidc::OidcClient::new(cache.clone()));
        }
        self.middleware = Middleware::new_with_oidc(cache, self.oidc.clone());
        self
    }

    /// Replaces the shared OIDC client (e.g. one sharing a runtime JWKS cache).
    ///
    /// Marks the client as explicitly injected: a later
    /// [`Self::with_jwks_cache`] will not silently discard it, and the
    /// middleware's OIDC client is updated to `oidc` immediately.
    #[must_use]
    pub fn with_oidc_client(mut self, oidc: Arc<vaelway_tls::oidc::OidcClient>) -> Self {
        self.middleware.oidc = oidc.clone();
        self.oidc = oidc;
        self.oidc_explicit = true;
        self
    }

    /// Returns the shared OIDC client.
    #[must_use]
    pub fn oidc_client(&self) -> Arc<vaelway_tls::oidc::OidcClient> {
        self.oidc.clone()
    }

    /// Returns the shared [`IpListRegistry`].
    #[must_use]
    pub fn ip_lists(&self) -> Arc<IpListRegistry> {
        self.ip_lists.clone()
    }

    /// Compiles before publishing, so a rejected reload leaves live routes intact.
    ///
    /// # Errors
    /// Returns routing compilation errors without modifying live state.
    pub fn apply_snapshot(&self, snapshot: Arc<RuntimeSnapshot>) -> Result<(), VaelwayError> {
        let router = CompiledRouter::new(snapshot.clone())?;
        let _guard = self
            .apply_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Rebuild QUIC server configs (e.g. new mTLS requirements) before
        // publishing, so a build failure leaves the old generation intact.
        let mut h3_updates: Vec<(
            quinn::Endpoint,
            Option<quinn::ServerConfig>,
            CompiledListener,
        )> = Vec::new();
        {
            let handles = self
                .h3_endpoints
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (name, (endpoint, old)) in handles.iter() {
                let listener = snapshot.listeners.iter().find(|l| &l.name == name);
                let (server_config, new_listener) =
                    match listener.and_then(|l| l.http3.as_ref().filter(|h| h.enabled)) {
                        Some(http3) => (
                            Some(crate::h3::build_server_config(
                                &self.resolver,
                                &snapshot.config.tls,
                                http3,
                            )?),
                            listener.cloned(),
                        ),
                        None => (None, listener.cloned()),
                    };
                if let Some(new_listener) = new_listener {
                    h3_updates.push((endpoint.clone(), server_config, new_listener));
                } else {
                    h3_updates.push((endpoint.clone(), None, old.clone()));
                }
            }
        }
        let health = Arc::new(self.active.load().health.fork(snapshot.clone()));
        self.active.store(Arc::new(ActiveGeneration::new(
            snapshot,
            router,
            health.clone(),
        )));
        {
            let mut handles = self
                .h3_endpoints
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (endpoint, server_config, new_listener) in &h3_updates {
                endpoint.set_server_config(server_config.clone());
                handles.insert(
                    new_listener.name.clone(),
                    (endpoint.clone(), new_listener.clone()),
                );
            }
        }
        self.health.follow(&health);
        self.health.sync_probes();
        Ok(())
    }

    /// Read-only view of the currently published snapshot.
    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.active.load().snapshot.clone()
    }

    /// Binds all configured listeners transactionally and starts background accept loops.
    ///
    /// # Errors
    /// Returns bind or TLS configuration errors; no accept loops start on partial failure.
    pub async fn start_listeners(
        self: &Arc<Self>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Vec<ListenerStatus>, VaelwayError> {
        if !self
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
        {
            return Err(VaelwayError::Conflict("listeners already started".into()));
        }
        let snapshot = self.snapshot();
        let mut bound = Vec::new();
        for config in &snapshot.listeners {
            let listener = TcpListener::bind(config.bind).await?;
            if config.tls || config.protocol == ListenerProtocol::Https {
                server_tls(&self.resolver, &snapshot, config)?;
            }
            let mut http3_endpoint = None;
            if let Some(http3) = config.http3.as_ref().filter(|h| h.enabled) {
                let tcp_local = listener.local_addr()?;
                let udp_bind = http3.udp_bind.unwrap_or(tcp_local);
                let (endpoint, udp_addr) = crate::h3::bind_endpoint(
                    &self.resolver,
                    &snapshot.config.tls,
                    http3,
                    udp_bind,
                )?;
                self.h3_endpoints
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(config.name.clone(), (endpoint.clone(), config.clone()));
                http3_endpoint = Some((endpoint, udp_addr));
            }
            // Precompute Alt-Svc once per listener from the actual UDP bind.
            let alt_svc = config.http3.as_ref().and_then(|http3| {
                if !http3.enabled || !http3.advertise_alt_svc {
                    return None;
                }
                let udp_port = http3_endpoint.as_ref().map_or_else(
                    || http3.udp_bind.unwrap_or(config.bind).port(),
                    |(_, addr)| addr.port(),
                );
                Some(format!("h3=\":{udp_port}\"; ma={}", http3.alt_svc_max_age))
            });
            let state = Arc::new(ListenerState {
                config: config.clone(),
                bind: listener.local_addr()?,
                alt_svc,
                active: AtomicU64::new(0),
                listening: std::sync::atomic::AtomicBool::new(true),
            });
            bound.push((listener, state, http3_endpoint));
        }
        let mut statuses = Vec::new();
        *self.shutdown.lock().unwrap_or_else(PoisonError::into_inner) = Some(shutdown.clone());
        for (listener, state, http3_endpoint) in bound {
            statuses.push(status(&state));
            self.listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(state.clone());
            let engine = self.clone();
            let shutdown = shutdown.clone();
            let loop_state = state.clone();
            let loop_shutdown = shutdown.clone();
            let worker = tokio::spawn(async move {
                engine
                    .accept_loop(listener, loop_state, loop_shutdown)
                    .await;
            });
            self.workers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(worker);
            if let Some((endpoint, udp_addr)) = http3_endpoint {
                self.udp_addrs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(state.config.name.clone(), udp_addr);
                let engine = self.clone();
                let config = state.config.clone();
                let shutdown = shutdown.clone();
                let worker = tokio::spawn(async move {
                    crate::h3::serve(engine, endpoint, udp_addr, config, shutdown).await;
                });
                self.workers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(worker);
            }
        }
        self.health.sync_probes();
        Ok(statuses)
    }

    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        state: Arc<ListenerState>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let _liveness = ListenerLiveness(state.clone());
        let mut connections = JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                Some(joined) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = joined {
                        tracing::error!(listener = %state.config.name, bind = %state.bind, %error, "connection worker failed");
                    }
                }
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            if retry_accept(&error, &state, &mut shutdown).await { continue; }
                            break;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    if state.config.max_connections.is_some_and(|max| state.active.load(Ordering::Relaxed) >= max as u64) { continue; }
                    if state.config.proxy_protocol.enabled {
                        if !self.is_trusted_proxy_protocol_peer(peer.ip(), &state.config.proxy_protocol) {
                            tracing::debug!(listener = %state.config.name, bind = %state.bind, %peer, "closing connection from untrusted PROXY protocol peer");
                            drop(stream);
                            continue;
                        }
                    } else if self.pre_tls_denied(peer, state.config.protocol) {
                        drop(stream);
                        continue;
                    }
                    state.active.fetch_add(1, Ordering::Relaxed);
                    metrics::gauge!("vaelway_active_connections", "listener" => state.config.name.clone()).increment(1.0);
                    let state = state.clone();
                    let engine = self.clone();
                    let shutdown = shutdown.clone();
                    connections.spawn(engine.serve_connection(stream, peer, state, shutdown));
                }
            }
        }
        state.listening.store(false, Ordering::Relaxed);
        drop(listener);
        drain_connections(connections, &state).await;
    }

    #[expect(
        clippy::large_futures,
        reason = "ordered request pipeline future retained by connection worker"
    )]
    async fn serve_connection(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        socket_peer: std::net::SocketAddr,
        state: Arc<ListenerState>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let guard = ConnectionGuard(state.clone());
        let config = state.config.clone();
        let generation = self.active.load_full();
        let socket_local = stream.local_addr().unwrap_or(state.bind);
        let Some((io, peer, local_dst)) = self
            .prepare_inbound_stream(stream, socket_peer, socket_local, &config, &state)
            .await
        else {
            return;
        };
        if config.protocol == ListenerProtocol::Tcp {
            if let Err(error) = crate::l4::serve(
                io,
                peer,
                local_dst,
                &config.name,
                generation.clone(),
                self.resolver.clone(),
                self.ip_lists.clone(),
            )
            .await
            {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, %error, "TCP connection closed");
            }
            return;
        }
        let Some(io) = self
            .accept_l7_tls(io, peer, &config, &state, &generation)
            .await
        else {
            return;
        };
        // Never pin a stale generation (router/health/client pool) for the
        // lifetime of a persistent keep-alive / HTTP2 connection; per-request
        // handling loads the current generation from `active`.
        drop(generation);
        let io = Box::new(crate::l4::IdleStream::with_timeouts(
            io,
            config.idle_timeout,
            config.read_timeout,
            config.write_timeout,
        ));
        let io = ConnectionIo {
            inner: io,
            _guard: guard,
        };
        let upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let io = crate::framing::FramingStream::new(io, upgraded.clone());
        let engine = self;
        let alt_svc = state.alt_svc.clone();
        let service = service_fn(move |request| {
            let engine = engine.clone();
            let config = config.clone();
            let alt_svc = alt_svc.clone();
            let upgraded = upgraded.clone();
            async move {
                let response =
                    crate::l7::handle(engine, request, peer, local_dst, config, alt_svc).await?;
                if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
                    upgraded.store(true, Ordering::Release);
                }
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        if !state.config.http2 || (!state.config.tls && !state.config.h2c) {
            builder = builder.http1_only();
        }
        builder
            .http1()
            .header_read_timeout(state.config.read_timeout)
            .timer(hyper_util::rt::TokioTimer::new());
        let connection = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = shutdown.changed() => {
                connection.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(state.config.drain_timeout, &mut connection).await;
            }
        }
    }

    async fn accept_l7_tls(
        &self,
        io: crate::l4::BoxIo,
        peer: std::net::SocketAddr,
        config: &CompiledListener,
        state: &ListenerState,
        generation: &ActiveGeneration,
    ) -> Option<crate::l4::BoxIo> {
        if !config.tls {
            return Some(io);
        }
        let cell = if config.http2 {
            &generation.l7_h2_tls
        } else {
            &generation.l7_tls
        };
        let tls = match cell
            .get_or_try_init(|| async {
                server_tls(&self.resolver, &generation.snapshot, config).map(TlsAcceptor::from)
            })
            .await
        {
            Ok(tls) => tls,
            Err(error) => {
                tracing::error!(listener = %config.name, bind = %state.bind, %error, "listener TLS configuration failed");
                return None;
            }
        };
        if let Some(ctrl) = &self.on_demand
            && ctrl.is_enabled()
        {
            let cfg_cell = if config.http2 {
                &generation.l7_h2_tls_config
            } else {
                &generation.l7_tls_config
            };
            let server_config = match cfg_cell
                .get_or_try_init(|| async {
                    server_tls(&self.resolver, &generation.snapshot, config)
                })
                .await
            {
                Ok(cfg) => cfg.clone(),
                Err(error) => {
                    tracing::error!(listener = %config.name, bind = %state.bind, %error, "listener TLS configuration failed");
                    return None;
                }
            };
            return self
                .accept_l7_tls_lazy(io, peer, config, state, Arc::clone(ctrl), server_config)
                .await;
        }
        match tokio::time::timeout(config.read_timeout, tls.accept(io)).await {
            Ok(Ok(stream)) => Some(Box::new(stream)),
            Ok(Err(error)) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, %error, "TLS handshake failed");
                None
            }
            Err(_) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, "TLS handshake timed out");
                None
            }
        }
    }

    async fn accept_l7_tls_lazy(
        &self,
        io: crate::l4::BoxIo,
        peer: std::net::SocketAddr,
        config: &CompiledListener,
        state: &ListenerState,
        ctrl: Arc<OnDemandController>,
        server_config: Arc<rustls::ServerConfig>,
    ) -> Option<crate::l4::BoxIo> {
        let start = match tokio::time::timeout(
            config.read_timeout,
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io),
        )
        .await
        {
            Ok(Ok(start)) => start,
            Ok(Err(error)) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, %error, "TLS ClientHello failed");
                return None;
            }
            Err(_) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, "TLS ClientHello timed out");
                return None;
            }
        };
        let hello = start.client_hello();
        let is_acme = hello.alpn().is_some_and(vaelway_tls::is_sole_acme_tls_alpn);
        let sni = hello.server_name().map(ToOwned::to_owned);
        if !is_acme
            && let Some(sni) = sni.as_deref()
            && !self.resolver.has_cert_for_sni(sni)
            && !self.resolver.has_alpn_challenge(sni)
            && let Err(error) = ctrl.ensure_cert_for_sni(sni).await
        {
            tracing::debug!(listener = %config.name, bind = %state.bind, %peer, %error, "on-demand TLS denied; closing handshake");
            return None;
        }
        match tokio::time::timeout(config.read_timeout, start.into_stream(server_config)).await {
            Ok(Ok(stream)) => Some(Box::new(stream)),
            Ok(Err(error)) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, %error, "TLS handshake failed");
                None
            }
            Err(_) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %peer, "TLS handshake timed out");
                None
            }
        }
    }

    async fn prepare_inbound_stream(
        &self,
        mut stream: tokio::net::TcpStream,
        socket_peer: std::net::SocketAddr,
        socket_local: std::net::SocketAddr,
        config: &CompiledListener,
        state: &ListenerState,
    ) -> Option<(crate::l4::BoxIo, std::net::SocketAddr, std::net::SocketAddr)> {
        if !config.proxy_protocol.enabled {
            return Some((Box::new(stream), socket_peer, socket_local));
        }
        let pp = match crate::proxy_protocol::read_inbound_header(
            &mut stream,
            socket_peer,
            socket_local,
            &config.proxy_protocol,
        )
        .await
        {
            Ok(pp) => pp,
            Err(error) => {
                tracing::debug!(listener = %config.name, bind = %state.bind, %socket_peer, %error, "PROXY protocol header rejected");
                return None;
            }
        };
        if self.pre_tls_denied(pp.effective_peer, config.protocol) {
            return None;
        }
        Some((
            Box::new(crate::l4::PrefixedStream::new(pp.leftover, stream)),
            pp.effective_peer,
            pp.local_dst,
        ))
    }

    fn is_trusted_proxy_protocol_peer(
        &self,
        peer_ip: std::net::IpAddr,
        pp: &vaelway_core::config::ProxyProtocolInboundConfig,
    ) -> bool {
        let active = self.active.load();
        let (cidrs, lists) = if !pp.trusted_cidrs.is_empty() || !pp.trusted_lists.is_empty() {
            (&pp.trusted_cidrs, &pp.trusted_lists)
        } else {
            (
                &active.snapshot.trusted_proxies,
                &active.snapshot.trusted_proxies_lists,
            )
        };
        cidrs
            .iter()
            .any(|net| vaelway_core::ip_matcher::ip_matches_net(net, peer_ip))
            || self.ip_lists.matches_any_list(lists, peer_ip)
    }

    pub(crate) fn pre_tls_denied(
        &self,
        peer: std::net::SocketAddr,
        protocol: ListenerProtocol,
    ) -> bool {
        let active = self.active.load();
        let evaluate_on_peer =
            protocol == ListenerProtocol::Tcp || !active.snapshot.ip_filter_use_forwarded_ip;
        if evaluate_on_peer
            && let Some(filter) = &active.snapshot.global_ip_filter
            && let Some(list) = self.ip_lists.matches_filter(filter, peer.ip())
        {
            metrics::counter!(
                "vaelway_ip_filter_denied_total",
                "scope" => "global",
                "list" => list
            )
            .increment(1);
            return true;
        }
        false
    }

    /// Waits for accept loops and their graceful drain after signalling shutdown.
    pub async fn wait_for_shutdown(&self) -> Result<(), VaelwayError> {
        let mut errors = Vec::new();
        let workers =
            std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner));
        for worker in workers {
            if let Err(error) = worker.await {
                errors.push(format!("listener worker: {error}"));
            }
        }
        let tunnels =
            std::mem::take(&mut *self.tunnels.lock().unwrap_or_else(PoisonError::into_inner));
        for tunnel in tunnels {
            if let Err(error) = tunnel.await {
                errors.push(format!("tunnel worker: {error}"));
            }
        }
        self.health.stop_probes();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(VaelwayError::Proxy(errors.join("; ")))
        }
    }

    pub(crate) fn spawn_tunnel(
        &self,
        drain: std::time::Duration,
        future: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let shutdown = self
            .shutdown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let task = tokio::spawn(async move {
            tokio::pin!(future);
            if let Some(mut shutdown) = shutdown {
                if !*shutdown.borrow() {
                    tokio::select! {
                        () = &mut future => return,
                        _ = shutdown.changed() => {}
                    }
                }
                let _ = tokio::time::timeout(drain, future).await;
            } else {
                future.await;
            }
        });
        let mut tunnels = self.tunnels.lock().unwrap_or_else(PoisonError::into_inner);
        tunnels.retain(|task| !task.is_finished());
        tunnels.push(task);
    }
}

fn transient_accept_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    ) || matches!(error.raw_os_error(), Some(23 | 24))
}

async fn drain_connections(mut connections: JoinSet<()>, state: &ListenerState) {
    let drain = async {
        while let Some(joined) = connections.join_next().await {
            if let Err(error) = joined {
                tracing::error!(listener = %state.config.name, bind = %state.bind, %error, "connection drain worker failed");
            }
        }
    };
    let _ = tokio::time::timeout(state.config.drain_timeout, drain).await;
    connections.abort_all();
    while let Some(joined) = connections.join_next().await {
        if let Err(error) = joined
            && !error.is_cancelled()
        {
            tracing::error!(listener = %state.config.name, bind = %state.bind, %error, "connection worker failed during cancellation");
        }
    }
}

async fn retry_accept(
    error: &std::io::Error,
    state: &ListenerState,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    tracing::error!(listener = %state.config.name, bind = %state.bind, %error, "listener accept failed");
    if !transient_accept_error(error) {
        return false;
    }
    tokio::select! {
        _ = shutdown.changed() => false,
        () = tokio::time::sleep(std::time::Duration::from_millis(50)) => true,
    }
}

fn status(state: &ListenerState) -> ListenerStatus {
    ListenerStatus {
        name: state.config.name.clone(),
        bind: state.bind,
        protocol: state.config.protocol,
        tls: state.config.tls,
        active_connections: state.active.load(Ordering::Relaxed),
        listening: state.listening.load(Ordering::Relaxed),
    }
}

fn server_tls(
    resolver: &Arc<DynamicCertResolver>,
    snapshot: &RuntimeSnapshot,
    listener: &CompiledListener,
) -> Result<Arc<rustls::ServerConfig>, VaelwayError> {
    let mut alpn = Vec::new();
    if listener.http2 {
        alpn.push(b"h2".to_vec());
    }
    alpn.push(b"http/1.1".to_vec());
    if snapshot.config.acme.enabled {
        alpn.push(vaelway_tls::ACME_TLS_ALPN.to_vec());
    }
    resolver.build_server_config_with_alpn(&snapshot.config.tls, alpn)
}

struct ConnectionGuard(Arc<ListenerState>);
struct ListenerLiveness(Arc<ListenerState>);
impl Drop for ListenerLiveness {
    fn drop(&mut self) {
        self.0.listening.store(false, Ordering::Release);
    }
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
        metrics::gauge!("vaelway_active_connections", "listener" => self.0.config.name.clone())
            .decrement(1.0);
    }
}

struct ConnectionIo {
    inner: crate::l4::BoxIo,
    _guard: ConnectionGuard,
}
impl tokio::io::AsyncRead for ConnectionIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for ConnectionIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[async_trait::async_trait]
impl ProxyStatusProvider for ProxyEngine {
    async fn snapshot_status(&self) -> ProxyRuntimeStatus {
        let snapshot = self.snapshot();
        ProxyRuntimeStatus {
            revision_id: snapshot.revision_id.clone(),
            generation: snapshot.generation,
            started_at: self.started_at,
            uptime_secs: self.started.elapsed().as_secs(),
            listeners: self
                .listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|s| status(s))
                .collect(),
            total_routes: snapshot.config.routes.len(),
            total_services: snapshot.services.len(),
            total_tcp_services: snapshot.tcp_services.len(),
        }
    }
    async fn upstream_health(&self) -> Vec<ServiceHealthReport> {
        self.health.reports()
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn transient_accept_failures_are_retryable_but_terminal_errors_are_not() {
        for error in [
            std::io::Error::from_raw_os_error(23),
            std::io::Error::from_raw_os_error(24),
            std::io::ErrorKind::ConnectionAborted.into(),
            std::io::ErrorKind::ConnectionReset.into(),
            std::io::ErrorKind::Interrupted.into(),
        ] {
            assert!(transient_accept_error(&error));
        }
        assert!(!transient_accept_error(
            &std::io::ErrorKind::PermissionDenied.into()
        ));
    }

    #[tokio::test]
    async fn listener_liveness_is_cleared_even_when_a_worker_panics() {
        let mut cfg = vaelway_core::VaelwayConfig::default();
        cfg.listeners.insert(
            "test".into(),
            vaelway_core::config::ListenerConfig::default(),
        );
        let snapshot =
            RuntimeSnapshot::compile("test", 1, cfg, &std::collections::BTreeMap::new()).unwrap();
        let state = Arc::new(ListenerState {
            config: snapshot.listeners[0].clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            alt_svc: None,
            active: AtomicU64::new(0),
            listening: std::sync::atomic::AtomicBool::new(true),
        });
        let worker_state = state.clone();
        let task = tokio::spawn(async move {
            let _guard = ListenerLiveness(worker_state);
            panic!("injected listener failure");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(!state.listening.load(Ordering::Acquire));
    }
    #[test]
    fn with_oidc_client_preserved_after_with_jwks_cache() {
        let mut cfg = vaelway_core::VaelwayConfig::default();
        cfg.listeners.insert(
            "test".into(),
            vaelway_core::config::ListenerConfig::default(),
        );
        let snapshot = Arc::new(
            RuntimeSnapshot::compile("test", 1, cfg, &std::collections::BTreeMap::new()).unwrap(),
        );
        let engine = ProxyEngine::new(
            snapshot.clone(),
            Arc::new(vaelway_tls::DynamicCertResolver::new_ring()),
            Arc::new(HealthRegistry::new(snapshot)),
            Arc::new(SlotOutcomeRecorder::new()),
            Arc::new(vaelway_tls::AcmeChallengeRegistry::new()),
            Arc::new(AccessLogger::noop()),
            Arc::new(OtlpSpanExporter::disabled()),
        )
        .unwrap();
        let custom = Arc::new(vaelway_tls::oidc::OidcClient::new(Arc::new(
            vaelway_tls::jwt::JwksCache::new(None),
        )));
        let cache = Arc::new(vaelway_tls::jwt::JwksCache::new(None));
        let engine = engine
            .with_oidc_client(custom.clone())
            .with_jwks_cache(cache);
        assert!(Arc::ptr_eq(&engine.oidc_client(), &custom));
        assert!(Arc::ptr_eq(&engine.middleware.oidc, &custom));
    }
}
