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
use tokio_rustls::TlsAcceptor;
use vaelway_core::config::ListenerProtocol;
use vaelway_core::error::VaelwayError;
use vaelway_core::snapshot::{CompiledListener, RuntimeSnapshot};
use vaelway_core::traits::{
    AcmeChallengeHandler, ListenerStatus, ProxyRuntimeStatus, ProxyStatusProvider,
    ServiceHealthReport,
};
use vaelway_deploy::SlotOutcomeRecorder;
use vaelway_observability::{AccessLogger, OtlpSpanExporter};
use vaelway_tls::DynamicCertResolver;

use crate::health::HealthRegistry;
use crate::l7::{CompiledRouter, Middleware};

#[derive(Debug)]
struct ListenerState {
    config: CompiledListener,
    bind: std::net::SocketAddr,
    active: AtomicU64,
    listening: std::sync::atomic::AtomicBool,
}

/// Shared data-plane engine with snapshot-bound L7 routing and live TLS resolution.
pub struct ProxyEngine {
    /// Current canonical snapshot.
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Current router, including its consistent snapshot.
    pub router: Arc<ArcSwap<CompiledRouter>>,
    /// Dynamic TLS certificate resolver.
    pub resolver: Arc<DynamicCertResolver>,
    /// Shared health checker.
    pub health: Arc<HealthRegistry>,
    /// Deployment outcome recorder.
    pub outcomes: Arc<SlotOutcomeRecorder>,
    pub(crate) acme: Arc<dyn AcmeChallengeHandler>,
    pub(crate) access: Arc<AccessLogger>,
    pub(crate) exporter: Arc<OtlpSpanExporter>,
    pub(crate) middleware: Middleware,
    started_at: OffsetDateTime,
    started: Instant,
    listeners: Mutex<Vec<Arc<ListenerState>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    tunnels: Mutex<Vec<JoinHandle<()>>>,
    shutdown: Mutex<Option<watch::Receiver<bool>>>,
    apply_lock: Mutex<()>,
}
impl fmt::Debug for ProxyEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEngine")
            .field("generation", &self.snapshot.load().generation)
            .finish_non_exhaustive()
    }
}

impl ProxyEngine {
    /// Constructs an engine without binding sockets.
    ///
    /// # Errors
    /// Returns routing compilation errors.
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
        Ok(Self {
            snapshot: Arc::new(ArcSwap::from(snapshot)),
            router: Arc::new(ArcSwap::from_pointee(router)),
            resolver,
            health,
            outcomes,
            acme,
            access,
            exporter,
            middleware: Middleware::default(),
            started_at: OffsetDateTime::now_utc(),
            started: Instant::now(),
            listeners: Mutex::new(Vec::new()),
            workers: Mutex::new(Vec::new()),
            tunnels: Mutex::new(Vec::new()),
            shutdown: Mutex::new(None),
            apply_lock: Mutex::new(()),
        })
    }

    /// Compiles before publishing, so a rejected reload leaves live routes intact.
    ///
    /// # Errors
    /// Returns routing compilation errors without modifying live state.
    pub fn apply_snapshot(&self, snapshot: Arc<RuntimeSnapshot>) -> Result<(), VaelwayError> {
        let router = Arc::new(CompiledRouter::new(snapshot.clone())?);
        let _guard = self
            .apply_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.health.update(snapshot.clone());
        self.snapshot.store(snapshot);
        self.router.store(router);
        self.health.sync_probes();
        Ok(())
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
        let snapshot = self.snapshot.load_full();
        let mut bound = Vec::new();
        for config in &snapshot.listeners {
            let listener = TcpListener::bind(config.bind).await?;
            let state = Arc::new(ListenerState {
                config: config.clone(),
                bind: listener.local_addr()?,
                active: AtomicU64::new(0),
                listening: std::sync::atomic::AtomicBool::new(true),
            });
            if config.tls || config.protocol == ListenerProtocol::Https {
                server_tls(&self.resolver, &snapshot, config)?;
            }
            bound.push((listener, state));
        }
        let mut statuses = Vec::new();
        *self.shutdown.lock().unwrap_or_else(PoisonError::into_inner) = Some(shutdown.clone());
        for (listener, state) in bound {
            statuses.push(status(&state));
            self.listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(state.clone());
            let engine = self.clone();
            let shutdown = shutdown.clone();
            let worker = tokio::spawn(async move {
                engine.accept_loop(listener, state, shutdown).await;
            });
            self.workers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(worker);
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
        let mut connections = JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break; };
                    if state.config.max_connections.is_some_and(|max| state.active.load(Ordering::Relaxed) >= max as u64) { continue; }
                    state.active.fetch_add(1, Ordering::Relaxed);
                    metrics::gauge!("vaelway_active_connections", "listener" => state.config.name.clone()).increment(1.0);
                    let state = state.clone();
                    let engine = self.clone();
                    let shutdown = shutdown.clone();
                    connections.spawn(async move {
                        let guard = ConnectionGuard(state.clone());
                        let config = state.config.clone();
                        let snapshot = engine.snapshot.load_full();
                        if config.protocol == ListenerProtocol::Tcp {
                            if let Err(error) = crate::l4::serve(stream, peer, &config.name, snapshot, engine.resolver.clone(), engine.health.clone()).await {
                                tracing::debug!(%error, "TCP connection closed");
                            }
                            return;
                        }
                        let io: crate::l4::BoxIo = if config.tls {
                            let Ok(tls) = server_tls(&engine.resolver, &snapshot, &config) else { return; };
                            match tokio::time::timeout(config.read_timeout, TlsAcceptor::from(tls).accept(stream)).await {
                                Ok(Ok(stream)) => Box::new(stream),
                                _ => return,
                            }
                        } else { Box::new(stream) };
                        let io = Box::new(crate::l4::IdleStream::with_timeouts(
                            io, config.idle_timeout, config.read_timeout, config.write_timeout,
                        ));
                        let io = ConnectionIo { inner: io, _guard: guard };
                        let service = service_fn(move |request| crate::l7::handle(engine.clone(), request, peer, config.clone()));
                        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                        if !state.config.http2 || (!state.config.tls && !state.config.h2c) { builder = builder.http1_only(); }
                        builder.http1().header_read_timeout(state.config.read_timeout).timer(hyper_util::rt::TokioTimer::new());
                        let connection = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
                        tokio::pin!(connection);
                        let mut shutdown = shutdown;
                        tokio::select! {
                            _ = &mut connection => {}
                            _ = shutdown.changed() => {
                                connection.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(state.config.drain_timeout, &mut connection).await;
                            }
                        }
                    });
                }
            }
        }
        state.listening.store(false, Ordering::Relaxed);
        drop(listener);
        let drain = async { while connections.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(state.config.drain_timeout, drain).await;
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }

    /// Waits for accept loops and their graceful drain after signalling shutdown.
    pub async fn wait_for_shutdown(&self) {
        let workers =
            std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner));
        for worker in workers {
            let _ = worker.await;
        }
        let tunnels =
            std::mem::take(&mut *self.tunnels.lock().unwrap_or_else(PoisonError::into_inner));
        for tunnel in tunnels {
            let _ = tunnel.await;
        }
        self.health.stop_probes();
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
        let snapshot = self.router.load().snapshot.clone();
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
