//! HTTP/3 (QUIC) integration tests over the shared L7 pipeline.

mod common;

use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Buf as _;
use http::{Request, StatusCode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls12_signature;
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpListener;
use tokio::sync::watch;
use vaelway_core::config::{
    CompressionConfig, FileServerConfig, Http3Config, HttpRouteConfig, IpFilterConfig,
    ListenerConfig, ListenerProtocol, PathRewriteConfig, ServiceConfig, UpstreamConfig,
    VaelwayConfig,
};
use vaelway_core::snapshot::RuntimeSnapshot;
use vaelway_deploy::SlotOutcomeRecorder;
use vaelway_observability::{AccessLogger, OtlpSpanExporter};
use vaelway_proxy::{HealthRegistry, ProxyEngine};
use vaelway_tls::{AcmeChallengeRegistry, DynamicCertResolver};

#[derive(Debug)]
struct SkipVerify {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Harness {
    engine: Arc<ProxyEngine>,
    tcp_addr: SocketAddr,
    udp_addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl Harness {
    async fn shutdown(&self) {
        let _ = self.stop.send(true);
        tokio::time::timeout(Duration::from_secs(5), self.engine.wait_for_shutdown())
            .await
            .expect("engine shutdown timed out")
            .unwrap();
    }
}

fn base_config(
    upstream: SocketAddr,
    file_root: Option<std::path::PathBuf>,
    deny_loopback: bool,
) -> VaelwayConfig {
    let mut config = VaelwayConfig::default();
    config.listeners.insert(
        "web".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ListenerProtocol::Https,
            tls: true,
            http2: true,
            drain_timeout: Duration::from_secs(2).into(),
            http3: Some(Http3Config::default()),
            ..ListenerConfig::default()
        },
    );
    config.services.insert(
        "app".into(),
        ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: upstream.to_string(),
                ..UpstreamConfig::default()
            }],
            ..ServiceConfig::default()
        },
    );
    let mut app = HttpRouteConfig::for_service("app");
    app.compression = Some(CompressionConfig {
        min_bytes: 1,
        ..CompressionConfig::default()
    });
    config.routes.insert("app".into(), app);
    if let Some(root) = file_root {
        config.routes.insert(
            "files".into(),
            HttpRouteConfig {
                paths: vec!["/files/{*rest}".into()],
                rewrite: Some(PathRewriteConfig {
                    strip_prefix: Some("/files".into()),
                    ..Default::default()
                }),
                file_server: Some(FileServerConfig {
                    root,
                    ..FileServerConfig::default()
                }),
                ..HttpRouteConfig::default()
            },
        );
    }
    if deny_loopback {
        config.security.ip_filter = Some(IpFilterConfig {
            deny: vec!["127.0.0.1/32".parse().unwrap()],
            ..Default::default()
        });
        config.security.ip_filter_use_forwarded_ip = false;
    }
    config
}

async fn start(config: VaelwayConfig) -> Harness {
    common::ring();
    let resolver = Arc::new(DynamicCertResolver::new_ring());
    let certificate = vaelway_tls::DevCa::generate_self_signed(&["localhost".into()], 1).unwrap();
    resolver.upsert_cert(&certificate).unwrap();
    resolver.set_fallback_from_stored(&certificate).unwrap();
    let snapshot = Arc::new(
        RuntimeSnapshot::compile("h3-test", 1, config, &std::collections::BTreeMap::new()).unwrap(),
    );
    let health = Arc::new(HealthRegistry::new(snapshot.clone()));
    let engine = Arc::new(
        ProxyEngine::new(
            snapshot,
            resolver,
            health,
            Arc::new(SlotOutcomeRecorder::new()),
            Arc::new(AcmeChallengeRegistry::new()),
            Arc::new(AccessLogger::noop()),
            Arc::new(OtlpSpanExporter::disabled()),
        )
        .unwrap(),
    );
    let (stop, receiver) = watch::channel(false);
    let listeners = engine.start_listeners(receiver).await.unwrap();
    let tcp_addr = listeners[0].bind;
    let udp_addr = engine.listener_udp_addrs()["web"];
    assert_eq!(udp_addr.port(), tcp_addr.port());
    Harness {
        engine,
        tcp_addr,
        udp_addr,
        stop,
    }
}

#[allow(deprecated)]
fn quic_client_config() -> quinn::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify { provider }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(cfg)).unwrap();
    quinn::ClientConfig::new(Arc::new(quic))
}

async fn connect_h3(
    udp_addr: SocketAddr,
) -> (
    quinn::Endpoint,
    h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
) {
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(quic_client_config(), udp_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut h3_conn, sender) = h3::client::builder()
        .build(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h3_conn.wait_idle().await;
    });
    (endpoint, sender)
}

async fn h3_request(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    chunks: &[&[u8]],
) -> (StatusCode, http::HeaderMap, bytes::Bytes) {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .version(http::Version::HTTP_3);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut stream = sender
        .send_request(builder.body(()).unwrap())
        .await
        .unwrap();
    if !chunks.is_empty() {
        for chunk in chunks {
            stream
                .send_data(bytes::Bytes::copy_from_slice(chunk))
                .await
                .unwrap();
        }
        stream.finish().await.unwrap();
    }
    let response = stream.recv_response().await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = bytes::BytesMut::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (status, headers, body.freeze())
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one live HTTP/3 server exercises the full matrix"
)]
async fn http3_get_streaming_post_range_and_compression() {
    let (backend_addr, backend_task) = common::backend().await;
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("data.txt"), b"0123456789").unwrap();
    let harness = start(base_config(
        backend_addr,
        Some(root.path().to_path_buf()),
        false,
    ))
    .await;

    // Alt-Svc advertised on HTTPS TCP (H1/H2) responses.
    let https = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let resp = https
        .get(format!(
            "https://localhost:{}/echo",
            harness.tcp_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()["alt-svc"].to_str().unwrap(),
        format!("h3=\":{}\"; ma=86400", harness.udp_addr.port())
    );
    let _ = resp.text().await.unwrap();

    let (_endpoint, mut sender) = connect_h3(harness.udp_addr).await;

    // HTTP/3 GET.
    let (status, _headers, body) = h3_request(&mut sender, "GET", "/echo?x=1", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["path"], "/echo?x=1");

    // Streaming POST upload in multiple chunks echoes exactly.
    let (status, _headers, body) = h3_request(
        &mut sender,
        "POST",
        "/upload",
        &[("content-type", "text/plain")],
        &[b"hello-", b"streaming-", b"world"],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["body"], "hello-streaming-world");

    // file_server byte range over HTTP/3.
    let (status, headers, body) = h3_request(
        &mut sender,
        "GET",
        "/files/data.txt",
        &[("range", "bytes=0-3")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(headers["content-range"], "bytes 0-3/10");
    assert_eq!(&body[..], b"0123");

    // Dynamic gzip over HTTP/3.
    let (status, headers, body) = h3_request(
        &mut sender,
        "GET",
        "/echo",
        &[("accept-encoding", "gzip")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-encoding"], "gzip");
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(&body[..])
        .read_to_end(&mut decoded)
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(json["path"], "/echo");

    // Dynamic zstd over HTTP/3.
    let (status, headers, body) = h3_request(
        &mut sender,
        "GET",
        "/echo",
        &[("accept-encoding", "zstd")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-encoding"], "zstd");
    let mut zstd_out = Vec::new();
    {
        let mut source: &[u8] = &body;
        let mut frame_decoder = ruzstd::decoding::FrameDecoder::new();
        while !source.is_empty() {
            frame_decoder.reset(&mut source).unwrap();
            while !frame_decoder.is_finished() || frame_decoder.can_collect() > 0 {
                frame_decoder
                    .decode_blocks(
                        &mut source,
                        ruzstd::decoding::BlockDecodingStrategy::UptoBytes(1024 * 1024),
                    )
                    .unwrap();
                frame_decoder.collect_to_writer(&mut zstd_out).unwrap();
            }
        }
    }
    let json: serde_json::Value = serde_json::from_slice(&zstd_out).unwrap();
    assert_eq!(json["path"], "/echo");

    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_pre_handshake_ip_filter_refuses_quic() {
    let (backend_addr, backend_task) = common::backend().await;
    let harness = start(base_config(backend_addr, None, true)).await;

    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = endpoint
        .connect_with(quic_client_config(), harness.udp_addr, "localhost")
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), connecting).await;
    assert!(
        !matches!(result, Ok(Ok(_))),
        "denied QUIC client must not complete a handshake"
    );

    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_graceful_goaway_drain_completes_in_flight() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/slow",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                "slow-ok"
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });
    let harness = start(base_config(backend_addr, None, false)).await;
    let (_endpoint, mut sender) = connect_h3(harness.udp_addr).await;

    let request_task =
        tokio::spawn(async move { h3_request(&mut sender, "GET", "/slow", &[], &[]).await });
    // Let the request reach the delayed upstream, then drain via shutdown.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = harness.stop.send(true);

    let (status, _headers, body) = tokio::time::timeout(Duration::from_secs(5), request_task)
        .await
        .expect("in-flight HTTP/3 request timed out")
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"slow-ok");

    harness.shutdown().await;

    // New QUIC connections are rejected after shutdown/close.
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = endpoint
        .connect_with(quic_client_config(), harness.udp_addr, "localhost")
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), connecting).await;
    assert!(
        !matches!(result, Ok(Ok(_))),
        "new QUIC connection must be rejected after shutdown"
    );
    backend_task.abort();
}
