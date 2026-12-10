//! Closed-loop loopback workloads with full body consumption and bounded operation timeouts.
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsConnector;
use vaelway_core::config::{
    HttpRouteConfig, ListenerProtocol, TcpServiceConfig, TcpTlsMode, TlsVersion, UpstreamConfig,
    VaelwayConfig,
};
use vaelway_core::traits::CertificateStore;
use vaelway_deploy::SlotOutcomeRecorder;
use vaelway_observability::{AccessLogger, OtlpSpanExporter};
use vaelway_proxy::{HealthRegistry, ProxyEngine};
use vaelway_runtime::{RuntimeOptions, VaelwayRuntime};
use vaelway_tls::{AcmeChallengeRegistry, DevCa, DynamicCertResolver, MemoryCertificateStore};

use crate::micro::{fixture, snapshot};
use crate::stats::{LoadResult, SampleStats};

const MIB: usize = 1_048_576;
const OP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct LoadOptions {
    pub concurrency: usize,
    pub duration: Duration,
    pub warmup: Duration,
}

impl LoadOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.concurrency > 0 && self.concurrency <= 4096,
            "concurrency must be 1..=4096"
        );
        ensure!(!self.duration.is_zero(), "duration must be positive");
        Ok(())
    }
}

/// Aborting a backend also drops its `JoinSet`, cancelling every accepted connection.
#[derive(Debug)]
struct Backend {
    address: SocketAddr,
    task: JoinHandle<()>,
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn http_backend() -> Result<Backend> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((socket, _)) = accepted else { break };
                    connections.spawn(async move {
                        if socket.set_nodelay(true).is_err() { return; }
                        let service = service_fn(|mut request: hyper::Request<Incoming>| async move {
                            let large = request.uri().path() == "/stream";
                            let mut uploaded = 0;
                            while let Some(frame) = request.body_mut().frame().await {
                                uploaded += frame?.data_ref().map_or(0, Bytes::len);
                            }
                            let count = if large && uploaded == 4 * MIB { 256 } else { 1 };
                            let data = if large { Bytes::from(vec![0x5a; 65536]) } else { Bytes::from_static(b"vaelway-bench\n") };
                            let body = StreamBody::new(stream::iter((0..count).map(move |_| Ok::<_, Infallible>(Frame::data(data.clone())))));
                            Ok::<_, hyper::Error>(hyper::Response::new(body))
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(socket), service).await;
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    Ok(Backend { address, task })
}

async fn echo_backend() -> Result<Backend> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { break };
                    connections.spawn(async move {
                        if socket.set_nodelay(true).is_err() { return; }
                        let (mut read, mut write) = socket.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    Ok(Backend { address, task })
}

fn config(address: SocketAddr) -> VaelwayConfig {
    let mut cfg = fixture(1);
    cfg.services.get_mut("s0").unwrap().upstreams[0].address = address.to_string();
    let mut route = HttpRouteConfig::for_service("s0");
    route.max_body_bytes = Some(0.into());
    cfg.routes.insert("r0".into(), route);
    cfg.listeners.get_mut("bench").unwrap().drain_timeout = Duration::from_secs(1).into();
    cfg.admin.enabled = false;
    cfg
}

#[derive(Debug)]
struct Proxy {
    engine: Arc<ProxyEngine>,
    address: SocketAddr,
    stop: watch::Sender<bool>,
    certificate_pem: String,
}
impl Proxy {
    async fn start(cfg: VaelwayConfig) -> Result<Self> {
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let cert = DevCa::generate_self_signed(&["localhost".into()], 1)?;
        resolver.upsert_cert(&cert)?;
        resolver.set_fallback_from_stored(&cert)?;
        let snapshot = snapshot(cfg, 1)?;
        let engine = Arc::new(ProxyEngine::new(
            snapshot.clone(),
            resolver,
            Arc::new(HealthRegistry::new(snapshot)),
            Arc::new(SlotOutcomeRecorder::new()),
            Arc::new(AcmeChallengeRegistry::new()),
            Arc::new(AccessLogger::noop()),
            Arc::new(OtlpSpanExporter::disabled()),
        )?);
        let (stop, receiver) = watch::channel(false);
        let listeners = engine.start_listeners(receiver).await?;
        Ok(Self {
            engine,
            address: listeners[0].bind,
            stop,
            certificate_pem: cert.cert_chain_pem,
        })
    }
    async fn shutdown(&self) -> Result<()> {
        self.stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(5), self.engine.wait_for_shutdown()).await??;
        Ok(())
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

#[derive(Clone, Debug)]
struct HttpWork {
    client: reqwest::Client,
    url: String,
    host: Option<String>,
    stream: bool,
    h2: bool,
    expected_bytes: Option<u64>,
    upload: Bytes,
}

impl HttpWork {
    fn loopback(address: SocketAddr, large: bool) -> Result<Self> {
        Self::new(
            format!("http://{address}{}", if large { "/stream" } else { "/" }),
            None,
            false,
            false,
            large,
            None,
        )
    }

    fn new(
        url: String,
        host: Option<String>,
        insecure: bool,
        h2: bool,
        large: bool,
        certificate: Option<reqwest::Certificate>,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(insecure)
            .timeout(OP_TIMEOUT)
            .pool_max_idle_per_host(4096);
        if h2 {
            builder = builder
                .http2_prior_knowledge()
                .min_tls_version(reqwest::tls::Version::TLS_1_3)
                .max_tls_version(reqwest::tls::Version::TLS_1_3);
        } else {
            builder = builder.http1_only();
        }
        if let Some(cert) = certificate {
            builder = builder.add_root_certificate(cert);
        }
        Ok(Self {
            client: builder.build()?,
            url,
            host,
            stream: large,
            h2,
            expected_bytes: Some(if large { 16 * 1_048_576 } else { 14 }),
            upload: if large {
                Bytes::from(vec![0x5a; 4 * MIB])
            } else {
                Bytes::new()
            },
        })
    }
    async fn operation(&self) -> Result<u64> {
        let mut request = if self.stream {
            self.client.post(&self.url).body(self.upload.clone())
        } else {
            self.client.get(&self.url)
        };
        if let Some(host) = &self.host {
            request = request.header(http::header::HOST, host);
        }
        let mut response = request.send().await?.error_for_status()?;
        if self.h2 {
            ensure!(
                response.version() == http::Version::HTTP_2,
                "HTTP/2 was not negotiated"
            );
        }
        let mut bytes = 0_u64;
        while let Some(chunk) = response.chunk().await? {
            if self.stream {
                ensure!(chunk.iter().all(|b| *b == 0x5a), "corrupt stream");
            }
            bytes += u64::try_from(chunk.len())?;
        }
        if let Some(expected) = self.expected_bytes {
            ensure!(
                bytes == expected,
                "unexpected body length {bytes}, expected {expected}"
            );
        }
        Ok(bytes + u64::try_from(self.upload.len())?)
    }
}

#[derive(Debug, Default)]
struct Samples {
    times: Vec<Duration>,
    bytes: u64,
    errors: u64,
}
impl Samples {
    fn record(&mut self, start: Instant, outcome: Result<u64>) {
        match outcome {
            Ok(bytes) => {
                self.times.push(start.elapsed());
                self.bytes += bytes;
            }
            Err(error) => {
                if self.errors == 0 {
                    eprintln!("worker operation failed: {error:#}");
                }
                self.errors += 1;
            }
        }
    }
}

async fn collect(
    mut tasks: JoinSet<Samples>,
    start: Instant,
    opts: &LoadOptions,
) -> Result<LoadResult> {
    let mut all = Samples::default();
    while let Some(worker) = tasks.join_next().await {
        let mut worker = worker.context("load worker panicked")?;
        all.times.append(&mut worker.times);
        all.bytes += worker.bytes;
        all.errors += worker.errors;
    }
    let stats = SampleStats::new(all.times, start.elapsed(), all.bytes, all.errors);
    ensure!(
        stats.samples > 0 && stats.errors == 0,
        "load failed: {} successes, {} errors",
        stats.samples,
        stats.errors
    );
    Ok(LoadResult {
        concurrency: opts.concurrency,
        duration_secs: opts.duration.as_secs_f64(),
        stats,
        proxy_overhead_us: None,
        throughput_retained_pct: None,
    })
}

async fn http_load(work: HttpWork, opts: &LoadOptions) -> Result<LoadResult> {
    // Establish the shared HTTP/2 pool connection before spawning multiplexed workers.
    // This also makes protocol/response failures fail fast instead of benchmarking error paths.
    work.operation().await?;
    let barrier = Arc::new(Barrier::new(opts.concurrency + 1));
    let mut tasks = JoinSet::new();
    for _ in 0..opts.concurrency {
        let work = work.clone();
        let barrier = barrier.clone();
        let opts = opts.clone();
        tasks.spawn(async move {
            let warmup_end = Instant::now() + opts.warmup;
            // Always preflight protocol/body correctness, even with --warmup 0.
            let mut samples = Samples::default();
            loop {
                if let Err(error) = work.operation().await {
                    eprintln!("HTTP preflight/warmup failed: {error:#}");
                    samples.errors += 1;
                    break;
                }
                if Instant::now() >= warmup_end {
                    break;
                }
            }
            barrier.wait().await;
            let deadline = Instant::now() + opts.duration;
            while Instant::now() < deadline && samples.errors == 0 {
                let before = Instant::now();
                samples.record(before, work.operation().await);
            }
            samples
        });
    }
    barrier.wait().await;
    collect(tasks, Instant::now(), opts).await
}

/// Only use against services you own or have explicit permission to load-test.
pub async fn external(
    url: String,
    host: Option<String>,
    insecure: bool,
    opts: &LoadOptions,
) -> Result<LoadResult> {
    opts.validate()?;
    let parsed = reqwest::Url::parse(&url)?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "URL must be HTTP(S)"
    );
    let mut work = HttpWork::new(url, host, insecure, false, false, None)?;
    work.expected_bytes = None;
    http_load(work, opts).await
}

async fn h2_load(backend: SocketAddr, opts: &LoadOptions) -> Result<LoadResult> {
    // Runtime metadata/audit remain file-backed by design; certificates are entirely in memory.
    std::fs::create_dir_all("target")?;
    let state = tempfile::Builder::new()
        .prefix("bench-runtime-")
        .tempdir_in("target")?;
    let mut cfg = config(backend);
    cfg.state_dir = state.path().to_owned();
    let listener = cfg.listeners.get_mut("bench").unwrap();
    listener.protocol = ListenerProtocol::Https;
    listener.tls = true;
    cfg.tls.min_version = TlsVersion::Tls13;
    let cert = DevCa::generate_self_signed(&["localhost".into()], 1)?;
    let root = reqwest::Certificate::from_pem(cert.cert_chain_pem.as_bytes())?;
    let store = Arc::new(MemoryCertificateStore::new());
    store.put(cert).await?;
    let runtime = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        cert_store: Some(store),
        ..RuntimeOptions::default()
    })
    .await?;
    let address = runtime.listeners()[0].bind;
    let work = HttpWork::new(
        format!("https://localhost:{}/", address.port()),
        None,
        false,
        true,
        false,
        Some(root),
    )?;
    let result = http_load(work, opts).await;
    runtime.shutdown().await?;
    result
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Connection = Box<dyn Io>;

async fn connection(
    address: SocketAddr,
    mode: TcpTlsMode,
    connector: &TlsConnector,
) -> Result<Connection> {
    let mut stream = TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    if mode == TcpTlsMode::Tcp {
        return Ok(Box::new(stream));
    }
    if mode == TcpTlsMode::Postgres {
        stream.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
        ensure!(
            stream.read_u8().await? == b'S',
            "Postgres SSLRequest rejected"
        );
    }
    let tls = connector.connect("localhost".try_into()?, stream).await?;
    ensure!(
        tls.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "not TLS 1.3"
    );
    Ok(Box::new(tls))
}

async fn exchange(stream: &mut Connection, data: &[u8], received: &mut [u8]) -> Result<u64> {
    let (mut read, mut write) = tokio::io::split(stream);
    tokio::try_join!(write.write_all(data), read.read_exact(received))?;
    ensure!(data == received, "corrupt TCP echo");
    Ok(u64::try_from(data.len())? * 2)
}

async fn tcp_load(backend: SocketAddr, mode: TcpTlsMode, opts: &LoadOptions) -> Result<LoadResult> {
    let mut cfg = config(backend);
    cfg.routes.clear();
    cfg.services.clear();
    let listener = cfg.listeners.get_mut("bench").unwrap();
    listener.protocol = ListenerProtocol::Tcp;
    listener.tls = mode != TcpTlsMode::Tcp;
    cfg.tcp_services.insert(
        "echo".into(),
        TcpServiceConfig {
            listener: "bench".into(),
            mode,
            upstreams: vec![UpstreamConfig {
                address: backend.to_string(),
                ..UpstreamConfig::default()
            }],
            ..TcpServiceConfig::default()
        },
    );
    let proxy = Proxy::start(cfg).await?;
    // Trust only this proxy's ephemeral certificate; require full TLS 1.3 handshakes.
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_pemfile::certs(&mut proxy.certificate_pem.as_bytes()) {
        roots.add(certificate?)?;
    }
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"postgresql".to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(tls));
    let barrier = Arc::new(Barrier::new(opts.concurrency + 1));
    let mut tasks = JoinSet::new();
    for _ in 0..opts.concurrency {
        let barrier = barrier.clone();
        let connector = connector.clone();
        let opts = opts.clone();
        let address = proxy.address;
        tasks.spawn(async move {
            let data = vec![0x5a; if mode == TcpTlsMode::Postgres { 8 } else { MIB }];
            let mut received = vec![0; data.len()];
            let mut saved: Option<Connection> = None;
            let mut samples = Samples::default();
            let warmup_end = Instant::now() + opts.warmup;
            loop {
                let outcome =
                    tcp_operation(address, mode, &connector, &mut saved, &data, &mut received)
                        .await;
                if let Err(error) = outcome {
                    eprintln!("TCP preflight/warmup failed: {error:#}");
                    samples.errors += 1;
                    break;
                }
                if Instant::now() >= warmup_end {
                    break;
                }
            }
            barrier.wait().await;
            let end = Instant::now() + opts.duration;
            while Instant::now() < end && samples.errors == 0 {
                let before = Instant::now();
                let outcome =
                    tcp_operation(address, mode, &connector, &mut saved, &data, &mut received)
                        .await;
                samples.record(before, outcome);
            }
            samples
        });
    }
    barrier.wait().await;
    let result = collect(tasks, Instant::now(), opts).await;
    proxy.shutdown().await?;
    result
}

async fn tcp_operation(
    address: SocketAddr,
    mode: TcpTlsMode,
    connector: &TlsConnector,
    saved: &mut Option<Connection>,
    data: &[u8],
    received: &mut [u8],
) -> Result<u64> {
    tokio::time::timeout(OP_TIMEOUT, async {
        if mode == TcpTlsMode::Postgres {
            let mut stream = connection(address, mode, connector).await?;
            // Include a tiny backend round trip to prove the TLS tunnel is usable.
            exchange(&mut stream, data, received).await?;
            Ok(0)
        } else {
            if saved.is_none() {
                *saved = Some(connection(address, mode, connector).await?);
            }
            exchange(saved.as_mut().unwrap(), data, received).await
        }
    })
    .await?
}

pub async fn run(scenario: &str, opts: &LoadOptions) -> Result<BTreeMap<String, LoadResult>> {
    opts.validate()?;
    ensure!(
        [
            "all",
            "l7-http1",
            "l7-h2",
            "l7-stream",
            "l7-reload",
            "l4-tcp",
            "l4-tls",
            "l4-pg"
        ]
        .contains(&scenario),
        "unknown scenario {scenario}"
    );
    let mut results = BTreeMap::new();
    let backend = http_backend().await?;
    let echo = echo_backend().await?;
    let selected = |s| scenario == "all" || scenario == s;
    if selected("l7-http1") {
        eprintln!("Running l7_http1_direct / l7_http1_proxy");
        let direct = http_load(HttpWork::loopback(backend.address, false)?, opts).await?;
        let proxy = Proxy::start(config(backend.address)).await?;
        let mut proxied = http_load(HttpWork::loopback(proxy.address, false)?, opts).await?;
        proxied.proxy_overhead_us = Some(proxied.stats.mean_us - direct.stats.mean_us);
        proxied.throughput_retained_pct =
            Some(proxied.stats.ops_per_sec / direct.stats.ops_per_sec * 100.0);
        results.insert("l7_http1_direct".into(), direct);
        results.insert("l7_http1_proxy".into(), proxied);
        proxy.shutdown().await?;
    }
    if selected("l7-h2") {
        eprintln!("Running l7_https_h2_proxy");
        results.insert(
            "l7_https_h2_proxy".into(),
            Box::pin(h2_load(backend.address, opts)).await?,
        );
    }
    for (selector, name, large, reload) in [
        ("l7-stream", "l7_stream_16mib", true, false),
        ("l7-reload", "l7_hot_reload_under_load", false, true),
    ] {
        if !selected(selector) {
            continue;
        }
        eprintln!("Running {name}");
        let cfg = config(backend.address);
        let proxy = Proxy::start(cfg.clone()).await?;
        let reloader = if reload {
            let engine = proxy.engine.clone();
            let mut alternate = cfg.clone();
            alternate.routes.get_mut("r0").unwrap().priority = 1;
            // Compile both outside the timed workload, isolating atomic generation publication.
            let snapshots = [snapshot(cfg, 2)?, snapshot(alternate, 3)?];
            Some(tokio::spawn(async move {
                let mut timer = tokio::time::interval(Duration::from_millis(50));
                let mut i = 0;
                loop {
                    timer.tick().await;
                    if let Err(error) = engine.apply_snapshot(snapshots[i % 2].clone()) {
                        break Err::<(), anyhow::Error>(error.into());
                    }
                    i += 1;
                }
            }))
        } else {
            None
        };
        let result = http_load(HttpWork::loopback(proxy.address, large)?, opts).await;
        if let Some(task) = reloader {
            task.abort();
            match task.await {
                Ok(result) => result?,
                Err(error) => ensure!(error.is_cancelled(), "reloader panicked: {error}"),
            }
        }
        proxy.shutdown().await?;
        results.insert(name.into(), result?);
    }
    for (selector, name, mode) in [
        ("l4-tcp", "l4_tcp_throughput", TcpTlsMode::Tcp),
        ("l4-tls", "l4_tls_throughput", TcpTlsMode::RawTls),
        ("l4-pg", "l4_postgres_tls_handshakes", TcpTlsMode::Postgres),
    ] {
        if selected(selector) {
            eprintln!("Running {name}");
            results.insert(name.into(), tcp_load(echo.address, mode, opts).await?);
        }
    }
    Ok(results)
}
