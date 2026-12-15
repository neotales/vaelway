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
        min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1),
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
    start_with_access(config, AccessLogger::noop()).await
}

async fn start_with_access(config: VaelwayConfig, access: AccessLogger) -> Harness {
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
            Arc::new(access),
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
    let (endpoint, _conn, sender) = connect_h3_conn(udp_addr).await;
    (endpoint, sender)
}

async fn connect_h3_conn(
    udp_addr: SocketAddr,
) -> (
    quinn::Endpoint,
    quinn::Connection,
    h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
) {
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(quic_client_config(), udp_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut h3_conn, sender) = h3::client::builder()
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h3_conn.wait_idle().await;
    });
    (endpoint, conn, sender)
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

#[tokio::test]
async fn http3_stalled_stream_does_not_block_sibling_request() {
    let (backend_addr, backend_task) = common::backend().await;
    let harness = start(base_config(backend_addr, None, false)).await;
    let (_endpoint, conn, mut sender) = connect_h3_conn(harness.udp_addr).await;

    // Open a raw bidi stream and send a partial HEADERS frame
    // (type 0x01, length 5, only 2 payload bytes) then stall.
    let (mut raw_send, _raw_recv) = conn.open_bi().await.unwrap();
    raw_send.write_all(&[0x01, 0x05, b'a', b'b']).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // A normal GET on the same connection must complete promptly.
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        h3_request(&mut sender, "GET", "/echo", &[], &[]),
    )
    .await;
    let (status, _headers, body) =
        result.expect("sibling HTTP/3 request blocked by stalled stream");
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["path"], "/echo");

    drop(raw_send);
    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_upstream_proxied_access_log_records_http3_protocol() {
    let (backend_addr, backend_task) = common::backend().await;
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("access.log");
    let access = AccessLogger::from_config(&vaelway_core::config::FileLogConfig {
        enabled: true,
        path: log_path.clone(),
        format: vaelway_core::config::LogFormat::Json,
        rotation: vaelway_core::config::LogRotation::Never,
    })
    .unwrap();
    let harness = start_with_access(base_config(backend_addr, None, false), access).await;
    let (_endpoint, mut sender) = connect_h3(harness.udp_addr).await;
    let (status, _headers, _body) = h3_request(&mut sender, "GET", "/echo", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);

    // Poll the access log file until the entry appears (non-blocking writer).
    let mut protocol = None;
    for _ in 0..50 {
        let mut text = String::new();
        if let Ok(entries) = std::fs::read_dir(dir.path()) {
            for entry in entries.flatten() {
                if let Ok(content) = std::fs::read_to_string(entry.path()) {
                    text.push_str(&content);
                }
            }
        }
        for line in text.lines() {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
                && value["path"] == "/echo"
            {
                protocol = value["protocol"].as_str().map(str::to_owned);
            }
        }
        if protocol.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        protocol.as_deref(),
        Some("HTTP/3"),
        "upstream-proxied HTTP/3 access log must record HTTP/3"
    );

    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_upstream_body_reset_yields_stream_error_not_clean_eof() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // Backend sends headers + partial body claiming 100 bytes, then drops.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 8192];
        let mut received = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            if received.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
            .await
            .unwrap();
        let _ = stream.shutdown().await;
        drop(stream);
    });
    let harness = start(base_config(backend_addr, None, false)).await;
    let (_endpoint, mut sender) = connect_h3(harness.udp_addr).await;

    let mut stream = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("https://localhost/echo")
                .version(http::Version::HTTP_3)
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    // The reset may surface at recv_response (if it beats header delivery)
    // or at recv_data; either is a stream error, never a clean EOF.
    let response = tokio::time::timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .expect("timed out waiting for response/reset");
    let outcome = match response {
        Err(_error) => Ok(true),
        Ok(response) => {
            assert_eq!(response.status(), StatusCode::OK);
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    match stream.recv_data().await {
                        Ok(Some(_chunk)) => {}
                        Ok(None) => return false,
                        Err(_error) => return true,
                    }
                }
            })
            .await
        }
    };
    assert!(
        outcome.expect("timed out waiting for stream reset"),
        "truncated upstream body must reset the HTTP/3 stream"
    );

    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_oversized_headers_rejected_by_max_header_list_size() {
    let (backend_addr, backend_task) = common::backend().await;
    let mut cfg = base_config(backend_addr, None, false);
    cfg.listeners
        .get_mut("web")
        .unwrap()
        .http3
        .as_mut()
        .unwrap()
        .max_header_list_size = vaelway_core::types::ConfigByteSize::from_bytes(1024);
    let harness = start(cfg).await;
    let (_endpoint, mut sender) = connect_h3(harness.udp_addr).await;
    let big = "x".repeat(4096);
    let req = Request::builder()
        .method("GET")
        .uri("https://localhost/echo")
        .version(http::Version::HTTP_3)
        .header("x-big", big)
        .body(())
        .unwrap();
    let mut stream = sender.send_request(req).await.unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .expect("oversized-header request timed out instead of being rejected");
    if let Ok(resp) = outcome {
        assert_ne!(
            resp.status(),
            StatusCode::OK,
            "oversized headers must not succeed"
        );
    }
    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_hot_reload_tls_client_cert_updates_live_endpoint() {
    let (backend_addr, backend_task) = common::backend().await;
    let harness = start(base_config(backend_addr, None, false)).await;
    // Baseline: unauthenticated QUIC connects.
    let (_ep, _conn, _sender) = connect_h3_conn(harness.udp_addr).await;

    // Client CA file for mTLS reload.
    let dir = tempfile::tempdir().unwrap();
    let ca = vaelway_tls::DevCa::generate_self_signed(&["client-ca".to_owned()], 1).unwrap();
    let ca_path = dir.path().join("client-ca.pem");
    std::fs::write(&ca_path, &ca.cert_chain_pem).unwrap();

    let mut cfg = harness.engine.snapshot().config.clone();
    cfg.tls.client_ca_pem = Some(ca_path);
    cfg.tls.require_client_cert = true;
    let snapshot = Arc::new(
        RuntimeSnapshot::compile("h3-reload", 2, cfg, &std::collections::BTreeMap::new()).unwrap(),
    );
    harness.engine.apply_snapshot(snapshot).unwrap();

    // New unauthenticated QUIC connections must now fail.
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = endpoint
        .connect_with(quic_client_config(), harness.udp_addr, "localhost")
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), connecting).await;
    // Quinn may complete the transport handshake before the client-cert
    // failure surfaces; the connection must still be unusable promptly.
    let rejected = match result {
        Ok(Ok(conn)) => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            conn.close_reason().is_some()
        }
        _ => true,
    };
    assert!(
        rejected,
        "unauthenticated QUIC must be rejected after mTLS hot reload"
    );
    harness.shutdown().await;
    backend_task.abort();
}

#[tokio::test]
async fn http3_persistent_connection_survives_reload_and_saturated_mirror() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // Sleeping shadow: accepts, stalls 5s per connection.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shadow_addr = listener.local_addr().unwrap();
    let shadow = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    let (backend_addr, backend_task) = common::backend().await;
    let mut config = base_config(backend_addr, None, false);
    config.services.insert(
        "shadow".into(),
        ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow_addr.to_string(),
                ..UpstreamConfig::default()
            }],
            ..ServiceConfig::default()
        },
    );
    config.routes.get_mut("app").unwrap().mirror =
        Some(vaelway_core::config::TrafficMirrorConfig {
            service: "shadow".into(),
            percentage: 100.0,
            max_in_flight: 1,
            timeout: Duration::from_millis(200).into(),
            max_body_bytes: vaelway_core::types::ConfigByteSize::from_bytes(65_536),
            ..Default::default()
        });
    let harness = start(config.clone()).await;
    let (_endpoint, _conn, mut sender) = connect_h3_conn(harness.udp_addr).await;

    let (status, headers, body) = h3_request(&mut sender, "GET", "/", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("alt-svc"), "H3 must not send alt-svc");
    assert!(!body.is_empty());

    // Live reload on the persistent QUIC connection.
    let snap2 = Arc::new(
        RuntimeSnapshot::compile(
            "h3-test",
            2,
            config.clone(),
            &std::collections::BTreeMap::new(),
        )
        .unwrap(),
    );
    harness.engine.apply_snapshot(snap2).unwrap();

    // Saturated mirror (1 permit, sleeping shadow) must not stall H3 streams.
    let (status, headers, body) = tokio::time::timeout(
        Duration::from_secs(3),
        h3_request(&mut sender, "GET", "/", &[], &[]),
    )
    .await
    .expect("H3 request stalled under saturated mirror");
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("alt-svc"));
    assert!(!body.is_empty());

    harness.shutdown().await;
    backend_task.abort();
    shadow.abort();
}
