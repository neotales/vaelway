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
    CompressionAlgorithm, CompressionConfig, CorsConfig, FileServerConfig, Http3Config,
    HttpRouteConfig, ListenerProtocol, PathRewriteConfig, ServiceConfig, TcpServiceConfig,
    TcpTlsMode, TlsVersion, TrafficMirrorConfig, UpstreamConfig, VaelwayConfig,
};
use vaelway_core::traits::CertificateStore;
use vaelway_deploy::SlotOutcomeRecorder;
use vaelway_observability::{AccessLogger, OtlpSpanExporter};
use vaelway_proxy::{HealthRegistry, ProxyEngine};
use vaelway_runtime::{RuntimeOptions, VaelwayRuntime};
use vaelway_tls::{AcmeChallengeRegistry, DevCa, DynamicCertResolver, MemoryCertificateStore};

use crate::micro::{fixture, snapshot};
use crate::stats::{
    LoadResult, ProcessMemorySnapshot, SampleStats, SoakPoint, SoakReport, StreamingStats,
    rss_slope_second_half, sample_process_memory,
};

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
                            let path = request.uri().path().to_owned();
                            let large = path == "/stream";
                            let json = path == "/json-64k";
                            let mut uploaded = 0;
                            while let Some(frame) = request.body_mut().frame().await {
                                uploaded += frame?.data_ref().map_or(0, Bytes::len);
                            }
                            let mut res = if json {
                                let payload = crate::micro::json_64k();
                                let frames: Vec<_> = (0..4).map(|i| Ok::<_, Infallible>(Frame::data(payload.slice(i * 16_384..(i + 1) * 16_384)))).collect();
                                let mut r = hyper::Response::new(StreamBody::new(stream::iter(frames)));
                                r.headers_mut().insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
                                r
                            } else {
                                let count = if large && uploaded == 4 * MIB { 256 } else { 1 };
                                let data = if large { Bytes::from(vec![0x5a; 65536]) } else { Bytes::from_static(b"vaelway-bench\n") };
                                let frames: Vec<_> = (0..count).map(|_| Ok::<_, Infallible>(Frame::data(data.clone()))).collect();
                                hyper::Response::new(StreamBody::new(stream::iter(frames)))
                            };
                            res.headers_mut().entry(http::header::CONTENT_TYPE).or_insert_with(|| http::HeaderValue::from_static("text/plain"));
                            Ok::<_, hyper::Error>(res)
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
    accept_encoding: Option<String>,
    expect_content_encoding: Option<String>,
    extra_headers: Vec<(String, String)>,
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
            accept_encoding: None,
            expect_content_encoding: None,
            extra_headers: Vec::new(),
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
        if let Some(ae) = &self.accept_encoding {
            request = request.header(http::header::ACCEPT_ENCODING, ae);
        }
        for (k, v) in &self.extra_headers {
            request = request.header(k.as_str(), v.as_str());
        }
        let mut response = request.send().await?.error_for_status()?;
        if let Some(expect) = &self.expect_content_encoding {
            let got = response
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            ensure!(
                got.eq_ignore_ascii_case(expect),
                "content-encoding {got} != {expect}"
            );
        }
        if self.h2 {
            ensure!(
                response.version() == http::Version::HTTP_2,
                "HTTP/2 was not negotiated"
            );
        }
        let mut bytes = 0_u64;
        while let Some(chunk) = response.chunk().await? {
            if self.stream && self.url.contains("/stream") {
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

fn decode_zstd(mut source: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ruzstd::decoding::FrameDecoder::new();
    let mut out = Vec::new();
    while !source.is_empty() {
        decoder.reset(&mut source)?;
        while !decoder.is_finished() || decoder.can_collect() > 0 {
            decoder.decode_blocks(
                &mut source,
                ruzstd::decoding::BlockDecodingStrategy::UptoBytes(1024 * 1024),
            )?;
            decoder.collect_to_writer(&mut out)?;
        }
        if decoder.is_finished() && source.is_empty() {
            break;
        }
    }
    Ok(out)
}

fn quic_client_config(cert_pem: &str) -> Result<quinn::ClientConfig> {
    #[allow(deprecated, reason = "workspace requires the ring crypto provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut cert_pem.as_bytes()) {
        roots.add(cert?)?;
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(cfg))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

async fn h3_sender(
    endpoint: &quinn::Endpoint,
    config: quinn::ClientConfig,
    udp: SocketAddr,
) -> Result<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>> {
    let conn = endpoint.connect_with(config, udp, "localhost")?.await?;
    let (mut driver, sender) = h3::client::builder()
        .build(h3_quinn::Connection::new(conn))
        .await?;
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    Ok(sender)
}

async fn h3_get(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(u16, http::HeaderMap, Bytes)> {
    use bytes::Buf as _;
    let mut builder = http::Request::builder()
        .method("GET")
        .uri(format!("https://localhost{path}"))
        .version(http::Version::HTTP_3);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut stream = sender.send_request(builder.body(())?).await?;
    stream.finish().await.ok();
    let response = stream.recv_response().await?;
    let status = response.status().as_u16();
    let hdrs = response.headers().clone();
    let mut body = bytes::BytesMut::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok((status, hdrs, body.freeze()))
}

async fn h3_load(backend: SocketAddr, opts: &LoadOptions) -> Result<LoadResult> {
    std::fs::create_dir_all("target")?;
    let state = tempfile::Builder::new()
        .prefix("bench-h3-")
        .tempdir_in("target")?;
    let mut cfg = config(backend);
    cfg.state_dir = state.path().to_owned();
    let listener = cfg.listeners.get_mut("bench").unwrap();
    listener.protocol = ListenerProtocol::Https;
    listener.tls = true;
    listener.http2 = true;
    listener.http3 = Some(Http3Config {
        max_concurrent_bidi_streams: u32::try_from(opts.concurrency.max(100)).unwrap_or(100),
        ..Http3Config::default()
    });
    cfg.tls.min_version = TlsVersion::Tls13;
    let proxy = Proxy::start(cfg).await?;
    let udp = proxy.engine.listener_udp_addrs()["bench"];
    let client_cfg = quic_client_config(&proxy.certificate_pem)?;
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let mut probe = h3_sender(&endpoint, client_cfg.clone(), udp).await?;
    let (status, hdrs, body) = h3_get(&mut probe, "/", &[]).await?;
    ensure!(status == 200, "h3 status {status}");
    ensure!(
        !hdrs.contains_key("alt-svc"),
        "h3 must not advertise alt-svc"
    );
    ensure!(body.len() == 14, "h3 body len {}", body.len());
    let barrier = Arc::new(Barrier::new(opts.concurrency + 1));
    let mut tasks = JoinSet::new();
    for _ in 0..opts.concurrency {
        let barrier = barrier.clone();
        let endpoint = endpoint.clone();
        let client_cfg = client_cfg.clone();
        let opts_c = opts.clone();
        tasks.spawn(async move {
            let mut samples = Samples::default();
            let Ok(mut sender) = h3_sender(&endpoint, client_cfg, udp).await else {
                samples.errors += 1;
                return samples;
            };
            let warmup_end = Instant::now() + opts_c.warmup;
            loop {
                match h3_get(&mut sender, "/", &[]).await {
                    Ok((200, hdrs, body)) if body.len() == 14 && !hdrs.contains_key("alt-svc") => {}
                    Ok(other) => {
                        eprintln!("h3 warmup bad status/len: {other:?}");
                        samples.errors += 1;
                        break;
                    }
                    Err(e) => {
                        eprintln!("h3 warmup failed: {e:#}");
                        samples.errors += 1;
                        break;
                    }
                }
                if Instant::now() >= warmup_end {
                    break;
                }
            }
            barrier.wait().await;
            let deadline = Instant::now() + opts_c.duration;
            while Instant::now() < deadline && samples.errors == 0 {
                let before = Instant::now();
                match h3_get(&mut sender, "/", &[]).await {
                    Ok((200, hdrs, body)) if body.len() == 14 && !hdrs.contains_key("alt-svc") => {
                        samples.record(before, Ok(14));
                    }
                    Ok(other) => {
                        eprintln!("h3 bad response: {other:?}");
                        samples.errors += 1;
                    }
                    Err(e) => {
                        eprintln!("h3 op failed: {e:#}");
                        samples.errors += 1;
                    }
                }
            }
            samples
        });
    }
    barrier.wait().await;
    let result = collect(tasks, Instant::now(), opts).await;
    endpoint.close(0_u32.into(), b"done");
    proxy.shutdown().await?;
    result
}

fn file_route_config(
    backend: SocketAddr,
    root: std::path::PathBuf,
    precompressed: bool,
) -> VaelwayConfig {
    let mut cfg = config(backend);
    let route = HttpRouteConfig {
        paths: vec!["/assets/{*rest}".into()],
        rewrite: Some(PathRewriteConfig {
            strip_prefix: Some("/assets".into()),
            ..PathRewriteConfig::default()
        }),
        priority: 10,
        file_server: Some(FileServerConfig {
            root,
            precompressed,
            etag: true,
            ..FileServerConfig::default()
        }),
        ..HttpRouteConfig::default()
    };
    cfg.routes.insert("files".into(), route);
    cfg
}

fn make_zstd_sidecar(dir: &std::path::Path, name: &str) {
    let payload = std::fs::read(dir.join(name)).unwrap_or_default();
    let mut out: Vec<u8> = Vec::new();
    let mut c = ruzstd::encoding::FrameCompressor::new(ruzstd::encoding::CompressionLevel::Fastest);
    c.set_source(std::io::Cursor::new(payload));
    c.set_drain(&mut out);
    c.compress();
    std::fs::write(dir.join(format!("{name}.zst")), out).unwrap();
}

async fn file_load(
    backend: SocketAddr,
    opts: &LoadOptions,
    precompressed: bool,
) -> Result<LoadResult> {
    std::fs::create_dir_all("target")?;
    let dir = tempfile::Builder::new()
        .prefix("bench-files-")
        .tempdir_in("target")?;
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.path().join("asset.json"), &payload)?;
    if precompressed {
        make_zstd_sidecar(dir.path(), "asset.json");
    }
    let cfg = file_route_config(backend, dir.path().to_path_buf(), precompressed);
    let proxy = Proxy::start(cfg).await?;
    let mut work = HttpWork::loopback(proxy.address, false)?;
    work.url = format!("http://{}/assets/asset.json", proxy.address);
    if precompressed {
        work.accept_encoding = Some("zstd".into());
        work.expect_content_encoding = Some("zstd".into());
        // Preflight: exact sidecar length + valid zstd decode.
        let client = reqwest::Client::new();
        let res = client
            .get(&work.url)
            .header(http::header::ACCEPT_ENCODING, "zstd")
            .send()
            .await?;
        ensure!(res.status() == 200, "zst preflight status {}", res.status());
        ensure!(
            res.headers()
                .get(http::header::CONTENT_ENCODING)
                .is_some_and(|v| v == "zstd")
        );
        let vary = res
            .headers()
            .get(http::header::VARY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        ensure!(vary.contains("Accept-Encoding"), "vary: {vary}");
        let bytes = res.bytes().await?;
        let sidecar_len = std::fs::metadata(dir.path().join("asset.json.zst"))?.len();
        ensure!(bytes.len() as u64 == sidecar_len, "sidecar len mismatch");
        let decoded = decode_zstd(&bytes)?;
        ensure!(decoded == payload, "zst decode mismatch");
        work.expected_bytes = Some(sidecar_len);
    } else {
        work.expected_bytes = Some(1024);
    }
    let result = http_load(work, opts).await;
    proxy.shutdown().await?;
    result
}

async fn compress_load(
    backend: SocketAddr,
    opts: &LoadOptions,
    ae: &str,
    alg: CompressionAlgorithm,
) -> Result<LoadResult> {
    let mut cfg = config(backend);
    cfg.routes.get_mut("r0").unwrap().compression = Some(CompressionConfig {
        enabled: true,
        algorithms: vec![alg],
        min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1024),
        ..CompressionConfig::default()
    });
    let proxy = Proxy::start(cfg).await?;
    let mut work = HttpWork::loopback(proxy.address, false)?;
    work.url = format!("http://{}/json-64k", proxy.address);
    work.accept_encoding = Some(ae.into());
    work.expect_content_encoding = Some(ae.into());
    work.expected_bytes = None;
    // Preflight decompress byte-for-byte.
    {
        let client = reqwest::Client::builder().no_proxy().build()?;
        let res = client
            .get(&work.url)
            .header(http::header::ACCEPT_ENCODING, ae)
            .send()
            .await?;
        ensure!(res.status() == 200);
        let wire = res.bytes().await?;
        let decoded: Vec<u8> = match alg {
            CompressionAlgorithm::Gzip => {
                use std::io::Read as _;
                let mut d = Vec::new();
                flate2::read::GzDecoder::new(&wire[..]).read_to_end(&mut d)?;
                d
            }
            CompressionAlgorithm::Zstd => decode_zstd(&wire)?,
            CompressionAlgorithm::Br => {
                use std::io::Read as _;
                let mut d = Vec::new();
                brotli::Decompressor::new(&wire[..], 4096).read_to_end(&mut d)?;
                d
            }
        };
        ensure!(
            decoded == crate::micro::json_64k().as_ref(),
            "decompress mismatch"
        );
    }
    let result = http_load(work, opts).await;
    proxy.shutdown().await?;
    result
}

async fn sleeping_shadow() -> Result<Backend> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    conns.spawn(async move {
                        let mut buf = [0_u8; 8192];
                        let _ = sock.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                    });
                }
                _ = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    });
    Ok(Backend { address, task })
}

async fn mirror_load(backend: SocketAddr, opts: &LoadOptions) -> Result<LoadResult> {
    let shadow = sleeping_shadow().await?;
    let mut cfg = config(backend);
    cfg.services.insert(
        "shadow".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow.address.to_string(),
                ..UpstreamConfig::default()
            }],
            ..ServiceConfig::default()
        },
    );
    cfg.routes.get_mut("r0").unwrap().mirror = Some(TrafficMirrorConfig {
        service: "shadow".into(),
        percentage: 100.0,
        max_in_flight: 16,
        timeout: Duration::from_millis(200).into(),
        max_body_bytes: vaelway_core::types::ConfigByteSize::from_bytes(65_536),
        strip_headers: vec!["authorization".into(), "cookie".into()],
        ..TrafficMirrorConfig::default()
    });
    let proxy = Proxy::start(cfg).await?;
    let mut work = HttpWork::loopback(proxy.address, false)?;
    work.stream = true;
    work.upload = Bytes::from(vec![b'x'; 1024]);
    work.expected_bytes = Some(14);
    work.extra_headers = vec![
        ("authorization".into(), "Bearer bench".into()),
        ("cookie".into(), "session=bench".into()),
    ];
    let mstart = sample_process_memory();
    let result = http_load(work, opts).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mend = sample_process_memory();
    eprintln!("l7_mirror_saturated memory start={mstart:?} end={mend:?}");
    proxy.shutdown().await?;
    result
}

/// Options for the bounded RSS/FD soak subcommand.
#[derive(Clone, Debug)]
pub struct SoakOptions {
    pub duration: Duration,
    pub warmup: Duration,
    pub concurrency: usize,
    pub reload_interval_ms: u64,
    pub max_rss_growth_pct: f64,
    pub max_rss_growth_kib: u64,
    pub max_fd_delta: usize,
}

/// Runs mixed concurrent H2 + H3 + `file_server` + compression + CORS + saturated
/// mirror load with `ip_lists` (50 ms) and `apply_snapshot` churn, checking RSS/FD bounds.
#[expect(
    clippy::too_many_lines,
    reason = "soak topology kept together for leak-check review"
)]
pub async fn soak(opts: &SoakOptions) -> Result<SoakReport> {
    ensure!(opts.concurrency >= 2, "soak concurrency must be >= 2");
    std::fs::create_dir_all("target")?;
    let backend = http_backend().await?;
    let shadow = sleeping_shadow().await?;
    let dir = tempfile::Builder::new()
        .prefix("bench-soak-files-")
        .tempdir_in("target")?;
    std::fs::write(dir.path().join("asset.json"), vec![b'a'; 1024])?;
    make_zstd_sidecar(dir.path(), "asset.json");
    let mut cfg = config(backend.address);
    cfg.services.insert(
        "shadow".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow.address.to_string(),
                ..UpstreamConfig::default()
            }],
            ..ServiceConfig::default()
        },
    );
    {
        let listener = cfg.listeners.get_mut("bench").unwrap();
        listener.protocol = ListenerProtocol::Https;
        listener.tls = true;
        listener.http2 = true;
        listener.http3 = Some(Http3Config {
            max_concurrent_bidi_streams: u32::try_from(opts.concurrency.max(100)).unwrap_or(100),
            ..Http3Config::default()
        });
        cfg.tls.min_version = TlsVersion::Tls13;
    }
    let route = cfg.routes.get_mut("r0").unwrap();
    route.compression = Some(CompressionConfig {
        enabled: true,
        min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1024),
        ..CompressionConfig::default()
    });
    route.cors = Some(CorsConfig {
        allow_origins: vec!["https://app.example.com".into()],
        ..CorsConfig::default()
    });
    route.ip_filter = Some(vaelway_core::config::IpFilterConfig {
        deny_lists: vec!["soak_bans".into()],
        ..Default::default()
    });
    route.mirror = Some(TrafficMirrorConfig {
        service: "shadow".into(),
        percentage: 100.0,
        max_in_flight: 8,
        timeout: Duration::from_millis(200).into(),
        max_body_bytes: vaelway_core::types::ConfigByteSize::from_bytes(65_536),
        strip_headers: vec!["authorization".into(), "cookie".into()],
        ..TrafficMirrorConfig::default()
    });
    let file_route = HttpRouteConfig {
        paths: vec!["/files/{*rest}".into()],
        rewrite: Some(PathRewriteConfig {
            strip_prefix: Some("/files".into()),
            ..PathRewriteConfig::default()
        }),
        priority: 10,
        file_server: Some(FileServerConfig {
            root: dir.path().to_path_buf(),
            precompressed: true,
            etag: true,
            ..FileServerConfig::default()
        }),
        ..HttpRouteConfig::default()
    };
    cfg.routes.insert("files".into(), file_route);
    cfg.ip_lists.insert(
        "soak_bans".into(),
        vaelway_core::config::IpListConfig::Inline {
            cidrs: vec!["11.0.0.0/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    let proxy = Proxy::start(cfg.clone()).await?;
    let udp = proxy.engine.listener_udp_addrs()["bench"];
    // ip_lists churn setup
    proxy.engine.ip_lists().upsert_list(
        "soak_bans",
        vaelway_core::ip_lists::IpListSourceKind::Inline,
        100_000,
        false,
    );
    proxy.engine.ip_lists().upsert_list(
        "soak_api",
        vaelway_core::ip_lists::IpListSourceKind::Api,
        100_000,
        false,
    );
    let ban_cidrs: Vec<ipnet::IpNet> = (0..5000_u32)
        .map(|i| {
            ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::from(0x0b00_0000_u32 + i * 2), 32).unwrap(),
            )
        })
        .collect();
    let ban_cidrs_b = ban_cidrs.clone();
    // Alternating snapshots for reload churn (precompiled outside timing).
    let mut alt_cfg = cfg.clone();
    alt_cfg.routes.get_mut("r0").unwrap().priority = 1;
    let snapshots = [snapshot(cfg.clone(), 2)?, snapshot(alt_cfg, 3)?];
    let root_cert = reqwest::Certificate::from_pem(proxy.certificate_pem.as_bytes())?;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // H2 workers
    let half = opts.concurrency / 2;
    let h2_count = half.max(1);
    let mut handles = Vec::new();
    for _ in 0..h2_count {
        let stop = stop.clone();
        let root = root_cert.clone();
        let port = proxy.address.port();
        let dur = opts.warmup + opts.duration;
        handles.push(tokio::spawn(async move {
            let mut st = StreamingStats::default();
            let Ok(work) = HttpWork::new(
                format!("https://localhost:{port}/"),
                None,
                false,
                true,
                false,
                Some(root),
            ) else {
                st.record_error();
                return st;
            };
            let end = Instant::now() + dur;
            while Instant::now() < end && !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let before = Instant::now();
                match tokio::time::timeout(Duration::from_secs(10), work.operation()).await {
                    Ok(Ok(bytes)) => st.record(before.elapsed(), bytes),
                    _ => st.record_error(),
                }
            }
            st
        }));
    }
    // H3 workers: / (gzip) and /files/asset.json alternating
    let h3_count = (opts.concurrency - h2_count).max(1);
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let client_cfg = quic_client_config(&proxy.certificate_pem)?;
    for w in 0..h3_count {
        let stop = stop.clone();
        let endpoint = endpoint.clone();
        let client_cfg = client_cfg.clone();
        let dur = opts.warmup + opts.duration;
        handles.push(tokio::spawn(async move {
            let mut st = StreamingStats::default();
            let Ok(mut sender) = h3_sender(&endpoint, client_cfg, udp).await else {
                st.record_error();
                return st;
            };
            let end = Instant::now() + dur;
            let mut i = w;
            while Instant::now() < end && !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let before = Instant::now();
                let outcome = if i % 2 == 0 {
                    h3_get(&mut sender, "/", &[("accept-encoding", "gzip, zstd")]).await
                } else {
                    h3_get(
                        &mut sender,
                        "/files/asset.json",
                        &[("accept-encoding", "zstd")],
                    )
                    .await
                };
                match outcome {
                    Ok((200, _, body)) => st.record(before.elapsed(), body.len() as u64),
                    _ => st.record_error(),
                }
                i += 1;
            }
            st
        }));
    }
    // ip_lists churn every 50ms
    let churn = {
        let lists = proxy.engine.ip_lists();
        let stop = stop.clone();
        let bans = ban_cidrs;
        let bans_b = ban_cidrs_b;
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_millis(50));
            let mut flip = false;
            let mut n: u32 = 9000;
            loop {
                timer.tick().await;
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                if flip {
                    let _ = lists.update_compiled("soak_bans", &bans, None, 1);
                } else {
                    let _ = lists.update_compiled("soak_bans", &bans_b, None, 2);
                }
                flip = !flip;
                let cidr = ipnet::IpNet::V4(
                    ipnet::Ipv4Net::new(std::net::Ipv4Addr::from(0x0c00_0000_u32 + n * 2), 32)
                        .unwrap(),
                );
                let entry = vaelway_core::ip_lists::ApiIpEntry {
                    cidr,
                    added_at: 1,
                    expires_at: None,
                    reason: None,
                };
                let _ = lists.add_api_entry("soak_api", entry);
                let _ = lists.remove_api_entry("soak_api", cidr);
                n += 1;
            }
        })
    };
    // reload churn
    let reloader = {
        let engine = proxy.engine.clone();
        let stop = stop.clone();
        let interval = Duration::from_millis(opts.reload_interval_ms.max(1));
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(interval);
            let mut i = 0_usize;
            loop {
                timer.tick().await;
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let _ = engine.apply_snapshot(snapshots[i % snapshots.len()].clone());
                i += 1;
            }
        })
    };
    tokio::time::sleep(opts.warmup).await;
    let start_snap = sample_process_memory();
    let soak_start = Instant::now();
    let mut points: Vec<SoakPoint> = Vec::new();
    let mut peak: Option<ProcessMemorySnapshot> = None;
    {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            if soak_start.elapsed() >= opts.duration {
                break;
            }
            if let Some(snap) = sample_process_memory() {
                let better = peak.as_ref().is_none_or(|p| snap.vm_rss_kib > p.vm_rss_kib);
                if better {
                    peak = Some(snap.clone());
                }
                points.push(SoakPoint {
                    elapsed_secs: soak_start.elapsed().as_secs_f64(),
                    vm_rss_kib: snap.vm_rss_kib,
                    vm_hwm_kib: snap.vm_hwm_kib,
                    open_fds: snap.open_fds,
                });
            }
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut total = StreamingStats::default();
    for h in handles {
        if let Ok(st) = h.await {
            total.merge(&st);
        }
    }
    let _ = churn.await;
    let _ = reloader.await;
    // Close QUIC clients before the pre-shutdown sample: load workers have
    // stopped, so remaining client sockets would be harness residue, not leaks.
    endpoint.close(0_u32.into(), b"done");
    drop(endpoint);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let pre_shutdown = sample_process_memory();
    proxy.shutdown().await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let post_shutdown = sample_process_memory();
    let slope = rss_slope_second_half(&points);
    let mut failures: Vec<String> = Vec::new();
    if total.errors > 0 {
        failures.push(format!("primary_errors={}", total.errors));
    }
    if total.count == 0 {
        failures.push("no samples".into());
    }
    let cmp_snap = |a: &Option<ProcessMemorySnapshot>| a.as_ref().map(|v| v.vm_rss_kib);
    if let (Some(start), Some(pre)) = (&start_snap, &pre_shutdown) {
        if pre.open_fds > start.open_fds + opts.max_fd_delta {
            failures.push(format!(
                "pre_shutdown fds {} > start {} + {}",
                pre.open_fds, start.open_fds, opts.max_fd_delta
            ));
        }
        #[allow(clippy::cast_precision_loss)]
        let pct_allow = (start.vm_rss_kib as f64 * opts.max_rss_growth_pct / 100.0) as u64;
        let allow = opts.max_rss_growth_kib.max(pct_allow);
        if pre.vm_rss_kib > start.vm_rss_kib + allow {
            failures.push(format!(
                "pre_shutdown rss {} > start {} + {allow}",
                pre.vm_rss_kib, start.vm_rss_kib
            ));
        }
    }
    if let (Some(start), Some(post)) = (&start_snap, &post_shutdown)
        && post.open_fds > start.open_fds + 2
    {
        failures.push(format!(
            "post_shutdown fds {} > start {} + 2",
            post.open_fds, start.open_fds
        ));
    }
    if opts.duration.as_secs() >= 60 && slope > 64.0 {
        failures.push(format!("rss slope {slope:.2} KiB/s > 64"));
    }
    let elapsed = opts.duration.as_secs_f64().max(0.001);
    #[allow(clippy::cast_precision_loss)]
    let ops_per_sec = total.count as f64 / elapsed;
    let _ = cmp_snap(&peak);
    let report = SoakReport {
        duration_secs: opts.duration.as_secs_f64(),
        warmup_secs: opts.warmup.as_secs_f64(),
        concurrency: opts.concurrency,
        passed: failures.is_empty(),
        failures: failures.clone(),
        primary_errors: total.errors,
        total_samples: total.count,
        bytes: total.bytes,
        mean_us: total.mean_us(),
        p50_us: total.percentile_us(500),
        p99_us: total.percentile_us(990),
        ops_per_sec,
        start: start_snap,
        peak,
        pre_shutdown,
        post_shutdown,
        rss_slope_kib_per_sec: slope,
        points,
    };
    drop(backend);
    drop(shadow);
    Ok(report)
}

#[expect(clippy::too_many_lines, reason = "scenario dispatch kept together")]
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
            "l4-pg",
            "l7-h3",
            "l7-files",
            "l7-files-zst",
            "l7-compress-gzip",
            "l7-compress-zstd",
            "l7-mirror"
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
    if selected("l7-h3") {
        eprintln!("Running l7_http3_proxy");
        results.insert(
            "l7_http3_proxy".into(),
            h3_load(backend.address, opts).await?,
        );
    }
    if selected("l7-files") {
        eprintln!("Running l7_file_server_1k");
        results.insert(
            "l7_file_server_1k".into(),
            file_load(backend.address, opts, false).await?,
        );
    }
    if selected("l7-files-zst") {
        eprintln!("Running l7_file_server_precompressed_zst");
        results.insert(
            "l7_file_server_precompressed_zst".into(),
            file_load(backend.address, opts, true).await?,
        );
    }
    for (selector, name, ae, alg) in [
        (
            "l7-compress-gzip",
            "l7_compress_gzip",
            "gzip",
            CompressionAlgorithm::Gzip,
        ),
        (
            "l7-compress-zstd",
            "l7_compress_zstd",
            "zstd",
            CompressionAlgorithm::Zstd,
        ),
    ] {
        if selected(selector) {
            eprintln!("Running {name}");
            results.insert(
                name.into(),
                compress_load(backend.address, opts, ae, alg).await?,
            );
        }
    }
    if selected("l7-mirror") {
        eprintln!("Running l7_mirror_saturated");
        results.insert(
            "l7_mirror_saturated".into(),
            mirror_load(backend.address, opts).await?,
        );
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
