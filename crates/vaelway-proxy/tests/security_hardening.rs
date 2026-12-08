//! Local-only wire regressions for the hardened data-plane boundaries.
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vaelway_core::config::{
    HealthCheckConfig, JwtAuthConfig, ListenerProtocol, TcpServiceConfig, TcpTlsMode,
    UpstreamConfig, UpstreamProtocol, VaelwayConfig,
};

fn token() -> (String, String) {
    let key = SigningKey::from_bytes(&[42; 32]);
    let jwks = serde_json::json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]}).to_string();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"test"}"#);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = URL_SAFE_NO_PAD.encode(serde_json::json!({"iss":"issuer","sub":"user-1","aud":"api","iat":now,"exp":now+600,"scope":"read"}).to_string());
    let input = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes());
    (jwks, format!("{input}.{signature}"))
}

async fn raw(proxy: &common::Running, request: &str) -> String {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(proxy.address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        String::from_utf8(bytes).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn connection_tokens_cannot_delete_verified_headers_and_trusted_metadata_is_rewritten() {
    let (addr, backend) = common::backend().await;
    let mut cfg = common::config(addr);
    cfg.security.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()];
    let (jwks, token) = token();
    let route = cfg.routes.get_mut("app").unwrap();
    route.jwt_auth = Some(JwtAuthConfig {
        jwks_json: Some(jwks),
        forward_claims_headers: BTreeMap::from([("sub".into(), "x-user".into())]),
        ..Default::default()
    });
    route
        .request_headers
        .set
        .insert("x-operator".into(), "trusted".into());
    let proxy = common::Running::new(cfg).await;
    let value: serde_json::Value = reqwest::Client::new()
        .get(proxy.url("/"))
        .bearer_auth(token)
        .header(
            "connection",
            "x-forwarded-for, x-forwarded-proto, x-forwarded-host, x-user, x-operator",
        )
        .header("x-user", "spoofed")
        .header("x-forwarded-for", "::ffff:192.0.2.1")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "evil.example")
        .header("forwarded", "host=evil.example")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(value["headers"]["x-user"], "user-1");
    assert_eq!(value["headers"]["x-operator"], "trusted");
    assert_eq!(value["headers"]["x-forwarded-proto"], "http");
    assert_eq!(
        value["headers"]["x-forwarded-host"],
        proxy.address.to_string()
    );
    assert!(
        value["headers"]["x-forwarded-for"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1")
    );
    assert!(value["headers"].get("forwarded").is_none());
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn ambiguous_paths_framing_and_non_websocket_upgrades_are_bad_requests() {
    let (addr, backend) = common::backend().await;
    let proxy = common::Running::new(common::config(addr)).await;
    for path in [
        "/app/..;/admin",
        "/app/foo/..%2fadmin",
        "/app/..%5cadmin",
        "/app/%00",
        "/app/%xx",
        "/app/a\\b",
    ] {
        let answer = raw(
            &proxy,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{path}: {answer}");
    }
    for headers in [
        "Content-Length: 0\r\nContent-Length: 1\r\n",
        "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
        "Upgrade: tcp\r\n",
        "Upgrade: websocket\r\nSec-WebSocket-Key: key\r\nSec-WebSocket-Version: 12\r\n",
        "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
    ] {
        let answer = raw(
            &proxy,
            &format!(
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close, upgrade\r\n{headers}\r\n"
            ),
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{headers}: {answer}");
    }
    let answer = raw(&proxy, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("HTTP/1.1 400"), "{answer}");
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn redirects_and_l7_wildcards_reject_unconfigured_or_multilabel_hosts() {
    let (addr, backend) = common::backend().await;
    let mut cfg = common::config(addr);
    cfg.routes.get_mut("app").unwrap().hosts = vec!["*.example.com".into()];
    let proxy = common::Running::new(cfg.clone()).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for (host, expected) in [
        ("a.example.com", 200),
        ("a.b.example.com", 404),
        ("example.com", 404),
    ] {
        assert_eq!(
            client
                .get(proxy.url("/"))
                .header("host", host)
                .send()
                .await
                .unwrap()
                .status(),
            expected
        );
    }
    cfg.listeners.get_mut("test").unwrap().redirect_https_port = Some(443);
    proxy
        .engine
        .apply_snapshot(common::snapshot(cfg, 2))
        .unwrap();
    // Listener policy is bound at startup, so use a fresh listener for redirect checks.
    let mut cfg = proxy.engine.snapshot().config.clone();
    cfg.listeners.get_mut("test").unwrap().redirect_https_port = Some(443);
    let redirect = common::Running::new(cfg).await;
    for (host, expected) in [
        ("a.example.com", 308),
        ("evil.example", 400),
        ("a.b.example.com", 400),
        ("example.com", 400),
    ] {
        assert_eq!(
            client
                .get(redirect.url("/"))
                .header("host", host)
                .send()
                .await
                .unwrap()
                .status(),
            expected
        );
    }
    redirect.shutdown().await;
    proxy.shutdown().await;
    backend.abort();
}

fn tcp_config(addr: std::net::SocketAddr, mode: TcpTlsMode) -> VaelwayConfig {
    let mut cfg = common::config(addr);
    cfg.routes.clear();
    cfg.services.clear();
    cfg.listeners.get_mut("test").unwrap().protocol = ListenerProtocol::Tcp;
    cfg.tcp_services.insert(
        "db".into(),
        TcpServiceConfig {
            listener: "test".into(),
            mode,
            upstreams: vec![UpstreamConfig {
                address: addr.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    cfg
}

#[tokio::test]
async fn postgres_gss_is_capped_without_opening_any_upstream() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = common::Running::new(tcp_config(
        backend.local_addr().unwrap(),
        TcpTlsMode::Postgres,
    ))
    .await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    for _ in 0..2 {
        client
            .write_all(&[0, 0, 0, 8, 4, 210, 22, 48])
            .await
            .unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'N');
    }
    client
        .write_all(&[0, 0, 0, 8, 4, 210, 22, 48])
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    // The rejected negotiation is finished, so an immediate accept poll is a deterministic oracle.
    assert!(
        tokio::time::timeout(Duration::ZERO, backend.accept())
            .await
            .is_err()
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn mysql_pre_auth_packet_over_64_kib_is_rejected_from_header_alone() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = backend.local_addr().unwrap();
    let fixture = tokio::spawn(async move {
        let (mut stream, _) = backend.accept().await.unwrap();
        let mut greeting = b"\x0a8.0-test\0".to_vec();
        greeting.extend(1_u32.to_le_bytes());
        greeting.extend(b"12345678\0");
        greeting.extend([0; 16]);
        let len = u32::try_from(greeting.len()).unwrap().to_le_bytes();
        stream
            .write_all(&[len[0], len[1], len[2], 0])
            .await
            .unwrap();
        stream.write_all(&greeting).await.unwrap();
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
    });
    let proxy = common::Running::new(tcp_config(addr, TcpTlsMode::Mysql)).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    let mut head = [0; 4];
    client.read_exact(&mut head).await.unwrap();
    let mut greeting = vec![0; usize::from(head[0])];
    client.read_exact(&mut greeting).await.unwrap();
    client.write_all(&[1, 0, 1, 1]).await.unwrap(); // 65,537 bytes; no body needed.
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    tokio::time::timeout(Duration::from_secs(2), fixture)
        .await
        .unwrap()
        .unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn fragmented_client_hello_is_replayed_losslessly_and_sni_wildcards_are_single_label() {
    common::ring();
    for (host, allowed) in [
        ("a.example.com", true),
        ("a.b.example.com", false),
        ("example.com", false),
    ] {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = tcp_config(backend.local_addr().unwrap(), TcpTlsMode::SniPassthrough);
        cfg.tcp_services.get_mut("db").unwrap().sni = vec!["*.example.com".into()];
        let proxy = common::Running::new(cfg).await;
        let config = vaelway_tls::build_upstream_tls_config(
            &vaelway_core::config::UpstreamTlsConfig::default(),
        )
        .unwrap();
        let mut connection = rustls::ClientConnection::new(
            config,
            rustls_pki_types::ServerName::try_from(host.to_owned()).unwrap(),
        )
        .unwrap();
        let mut record = Vec::new();
        connection.write_tls(&mut record).unwrap();
        let payload = &record[5..];
        let mut fragments = Vec::new();
        for chunk in payload.chunks(7) {
            let len = u16::try_from(chunk.len()).unwrap().to_be_bytes();
            fragments.extend([0x16, 3, 1, len[0], len[1]]);
            fragments.extend(chunk);
        }
        let mut client = TcpStream::connect(proxy.address).await.unwrap();
        client.write_all(&fragments).await.unwrap();
        if allowed {
            let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(2), backend.accept())
                .await
                .unwrap()
                .unwrap();
            let mut received = vec![0; fragments.len()];
            upstream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, fragments);
        } else {
            let mut byte = [0];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert!(
                tokio::time::timeout(Duration::ZERO, backend.accept())
                    .await
                    .is_err()
            );
        }
        proxy.shutdown().await;
    }
}

#[tokio::test]
async fn active_https_probes_use_tls_and_keep_a_real_backend_healthy() {
    common::ring();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let resolver = Arc::new(vaelway_tls::DynamicCertResolver::new_ring());
    let cert = vaelway_tls::DevCa::generate_self_signed(&["localhost".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&cert).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(
        resolver
            .build_server_config_with_alpn(
                &vaelway_core::config::TlsConfig::default(),
                vec![b"http/1.1".to_vec()],
            )
            .unwrap(),
    );
    let (observed, mut probes) = tokio::sync::mpsc::unbounded_channel();
    let backend = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let observed = observed.clone();
            tokio::spawn(async move {
                let stream = acceptor.accept(stream).await.unwrap();
                let service = hyper::service::service_fn(move |_| {
                    observed.send(()).unwrap();
                    async {
                        Ok::<_, std::convert::Infallible>(http::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                        ))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    for protocol in [UpstreamProtocol::Https, UpstreamProtocol::Http1] {
        let mut cfg = common::config(addr);
        let service = cfg.services.get_mut("app").unwrap();
        service.protocol = protocol;
        service.tls_upstream.enabled = true;
        service.tls_upstream.insecure_skip_verify = true;
        service.health_check = Some(HealthCheckConfig {
            interval: Duration::from_millis(5).into(),
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            ..Default::default()
        });
        let proxy = common::Running::new(cfg).await;
        tokio::time::timeout(Duration::from_secs(3), async {
            for _ in 0..3 {
                probes.recv().await.unwrap();
            }
            loop {
                let reports = proxy.engine.health.reports();
                if reports[0].slots[0].upstreams[0].last_checked.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(proxy.engine.health.reports()[0].slots[0].upstreams[0].healthy);
        assert_eq!(reqwest::get(proxy.url("/")).await.unwrap().status(), 200);
        proxy.shutdown().await;
    }
    backend.abort();
}

#[tokio::test]
async fn quiet_websocket_tunnel_expires_on_both_halves_without_process_shutdown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (closed, done) = tokio::sync::oneshot::channel();
    let closed = Arc::new(std::sync::Mutex::new(Some(closed)));
    let backend = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service =
            hyper::service::service_fn(move |mut request: http::Request<hyper::body::Incoming>| {
                let closed = closed.clone();
                async move {
                    let upgrade = hyper::upgrade::on(&mut request);
                    tokio::spawn(async move {
                        let mut stream = hyper_util::rt::TokioIo::new(upgrade.await.unwrap());
                        let mut byte = [0];
                        let result = stream.read(&mut byte).await;
                        closed.lock().unwrap().take().unwrap().send(result).unwrap();
                    });
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(101)
                            .header("connection", "upgrade")
                            .header("upgrade", "websocket")
                            .body(http_body_util::Full::new(bytes::Bytes::new()))
                            .unwrap(),
                    )
                }
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .with_upgrades()
            .await;
    });
    let mut cfg = common::config(address);
    cfg.listeners.get_mut("test").unwrap().idle_timeout = Duration::from_millis(100).into();
    let proxy = common::Running::new(cfg).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: key\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !response.ends_with(b"\r\n\r\n") {
            response.push(client.read_u8().await.unwrap());
        }
        assert!(response.starts_with(b"HTTP/1.1 101"));
        let mut byte = [0];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        assert_eq!(done.await.unwrap().unwrap(), 0);
    })
    .await
    .unwrap();
    proxy.shutdown().await;
    backend.abort();
}
