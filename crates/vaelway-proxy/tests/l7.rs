mod common;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vaelway_core::config::{
    CircuitBreakerConfig, CompressionConfig, CorsConfig, FileServerConfig, HttpRouteConfig,
    IpFilterConfig, IpListConfig, JwtAuthConfig, ListenerProtocol, PassiveHealthConfig,
    PathRewriteConfig, ProxyProtocolInboundConfig, ProxyProtocolVersion, RateLimitConfig,
    RetryConfig, SecurityHeadersConfig, SlotConfig, SlotPinningConfig, StaticRedirectConfig,
    StaticResponseConfig, TrafficMirrorConfig, UpstreamConfig, UpstreamProtocol, UpstreamTlsConfig,
};
use vaelway_core::ip_lists::IpListSourceKind;
use vaelway_core::traits::ProxyStatusProvider;
use vaelway_core::types::ConfigDuration;
use vaelway_proxy::PrefixedStream;
use vaelway_proxy::proxy_protocol::{encode_outbound_header, read_inbound_header};
use vaelway_tls::build_upstream_tls_config;

#[tokio::test]
async fn http1_normalization_rewrite_forwarding_and_snapshot_swap() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    let route = config.routes.get_mut("app").unwrap();
    route.paths = vec!["/api/{*rest}".into()];
    route.rewrite = Some(PathRewriteConfig {
        strip_prefix: Some("/api".into()),
        add_prefix: Some("/v1".into()),
        replace_path: None,
    });
    route
        .request_headers
        .set
        .insert("x-added".into(), "yes".into());
    let proxy = common::Running::new(config.clone()).await;
    let mut stream = TcpStream::connect(proxy.address).await.unwrap();
    stream.write_all(b"GET /api/a/../b?q=1 HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 10.0.0.1\r\nForwarded: for=evil\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut result = String::new();
    stream.read_to_string(&mut result).await.unwrap();
    assert!(result.contains("200 OK"), "{result}");
    assert!(result.contains("/v1/b?q=1"), "{result}");
    assert!(result.contains("\"x-forwarded-for\":\"127.0.0.1\""));
    assert!(!result.contains("evil"));
    assert!(result.contains("\"x-added\":\"yes\""));
    config.routes.get_mut("app").unwrap().paths = vec!["/changed".into()];
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 2))
        .unwrap();
    let client = reqwest::Client::new();
    assert_eq!(
        client
            .get(proxy.url("/api/b"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        client
            .get(proxy.url("/changed"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(proxy.engine.snapshot_status().await.generation, 2);
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn acme_precedes_redirect_and_routing() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config
        .listeners
        .get_mut("test")
        .unwrap()
        .redirect_https_port = Some(8443);
    config.routes.get_mut("app").unwrap().hosts = vec!["example.com".into()];
    let proxy = common::Running::new(config).await;
    let _guard = proxy.acme.register_http01("token", "token.key");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(proxy.url("/.well-known/acme-challenge/token"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "application/octet-stream"
    );
    assert_eq!(response.text().await.unwrap(), "token.key");
    let response = client
        .get(proxy.url("/other?q=1"))
        .header("host", "example.com:80")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 308);
    assert_eq!(
        response.headers()["location"],
        "https://example.com:8443/other?q=1"
    );
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn cidr_rate_limit_and_body_limit() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().ip_filter = Some(IpFilterConfig {
        allow: vec![],
        deny: vec!["127.0.0.0/8".parse().unwrap()],
        ..IpFilterConfig::default()
    });
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        403
    );
    let route = config.routes.get_mut("app").unwrap();
    route.ip_filter = None;
    route.rate_limit = Some(RateLimitConfig {
        per_minute: Some(1),
        ..RateLimitConfig::default()
    });
    proxy
        .engine
        .apply_snapshot(common::snapshot(config.clone(), 2))
        .unwrap();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        200
    );
    let response = client.get(proxy.url("/")).send().await.unwrap();
    assert_eq!(response.status(), 429);
    assert!(
        response.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    let route = config.routes.get_mut("app").unwrap();
    route.rate_limit = None;
    route.max_body_bytes = Some(4.into());
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 3))
        .unwrap();
    assert_eq!(
        client
            .post(proxy.url("/"))
            .body("12345")
            .send()
            .await
            .unwrap()
            .status(),
        413
    );
    proxy.shutdown().await;
    backend.abort();
}

fn signed_token() -> (String, String) {
    let key = SigningKey::from_bytes(&[42; 32]);
    let jwks = serde_json::json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]}).to_string();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"test"}"#);
    let claims = URL_SAFE_NO_PAD.encode(serde_json::json!({"iss":"issuer","sub":"user-1","aud":"api","exp":now+600,"iat":now,"scope":"read write"}).to_string());
    let input = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes());
    (jwks, format!("{input}.{signature}"))
}

#[tokio::test]
async fn ed25519_jwt_scopes_and_verified_claim_headers() {
    let (address, backend) = common::backend().await;
    let (jwks, token) = signed_token();
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().jwt_auth = Some(JwtAuthConfig {
        jwks_json: Some(jwks),
        issuer: Some("issuer".into()),
        audience: Some("api".into()),
        required_scopes: vec!["read".into()],
        forward_claims_headers: BTreeMap::from([("sub".into(), "x-user".into())]),
        ..JwtAuthConfig::default()
    });
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();
    assert_eq!(
        client
            .get(proxy.url("/"))
            .bearer_auth("invalid")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let response: serde_json::Value = client
        .get(proxy.url("/"))
        .bearer_auth(&token)
        .header("x-user", "spoofed")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response["headers"]["x-user"], "user-1");
    config
        .routes
        .get_mut("app")
        .unwrap()
        .jwt_auth
        .as_mut()
        .unwrap()
        .required_scopes = vec!["admin".into()];
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 2))
        .unwrap();
    assert_eq!(
        client
            .get(proxy.url("/"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "live JWKS fixture plus assertions")]
async fn rs256_and_es256_via_live_jwks_url_forward_claims_and_reject_forged() {
    use rsa::traits::PublicKeyParts as _;
    use sha2::Sha256;

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }
    fn claims(scope: &str) -> String {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        serde_json::json!({
            "iss": "https://idp.test", "sub": "user-1", "aud": "api",
            "exp": now + 600, "iat": now, "scope": scope
        })
        .to_string()
    }

    // RS256 test key (2048-bit) and ES256 test key, served by a live JWKS URL.
    let (rsa_signer, rsa_jwk) = tokio::task::spawn_blocking(|| {
        let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pub_key = rsa::PublicKey::from(private.clone());
        let jwk = serde_json::json!({
            "kty": "RSA", "kid": "rsa1", "alg": "RS256",
            "n": b64(&pub_key.n().to_be_bytes_trimmed_vartime()),
            "e": b64(&pub_key.e().to_be_bytes_trimmed_vartime())
        });
        (rsa::pkcs1v15::SigningKey::<Sha256>::new(private), jwk)
    })
    .await
    .unwrap();
    let es256 = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let point = es256.verifying_key().to_sec1_bytes();
    let ec_jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": "ec1", "alg": "ES256",
        "x": b64(&point[1..33]), "y": b64(&point[33..65])
    });
    let jwks_body = serde_json::json!({"keys": [rsa_jwk, ec_jwk]}).to_string();
    let app = axum::Router::new().route(
        "/jwks.json",
        axum::routing::get(move || {
            let body = jwks_body.clone();
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = listener.local_addr().unwrap();
    let jwks_server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let make_rsa_token = |scope: &str| {
        use rsa::signature::{SignatureEncoding as _, Signer as _};
        let header = b64(br#"{"alg":"RS256","kid":"rsa1"}"#);
        let input = format!("{}.{}", header, b64(claims(scope).as_bytes()));
        format!(
            "{input}.{}",
            b64(&rsa_signer.sign(input.as_bytes()).to_vec())
        )
    };
    let make_ec_token = |scope: &str| {
        let header = b64(br#"{"alg":"ES256","kid":"ec1"}"#);
        let input = format!("{}.{}", header, b64(claims(scope).as_bytes()));
        let sig = <p256::ecdsa::SigningKey as p256::ecdsa::signature::Signer<
            p256::ecdsa::Signature,
        >>::sign(&es256, input.as_bytes());
        format!("{input}.{}", b64(&sig.to_bytes()))
    };

    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().jwt_auth = Some(JwtAuthConfig {
        jwks_url: Some(format!("http://{jwks_addr}/jwks.json")),
        allow_insecure_http: true,
        allow_private_ips: true,
        issuer: Some("https://idp.test".into()),
        audience: Some("api".into()),
        required_scopes: vec!["read".into()],
        forward_claims_headers: BTreeMap::from([("sub".into(), "x-user".into())]),
        ..JwtAuthConfig::default()
    });
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    for token in [make_rsa_token("read"), make_ec_token("read")] {
        let response: serde_json::Value = client
            .get(proxy.url("/"))
            .bearer_auth(&token)
            .header("x-user", "spoofed")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(response["headers"]["x-user"], "user-1");
    }

    let mut forged = make_rsa_token("read");
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'Q' } else { 'A' });
    assert_eq!(
        client
            .get(proxy.url("/"))
            .bearer_auth(forged)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(proxy.url("/"))
            .bearer_auth(make_ec_token("write"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    proxy.shutdown().await;
    backend.abort();
    jwks_server.abort();
}

#[tokio::test]
async fn blue_green_header_cookie_and_weighted_split() {
    let (a, backend_a) = common::backend().await;
    let (b, backend_b) = common::backend().await;
    let mut config = common::config(a);
    let service = config.services.get_mut("app").unwrap();
    service.upstreams.clear();
    service.slots = BTreeMap::from([
        (
            "blue".into(),
            SlotConfig {
                weight: 50,
                upstreams: vec![UpstreamConfig {
                    address: a.to_string(),
                    ..UpstreamConfig::default()
                }],
            },
        ),
        (
            "green".into(),
            SlotConfig {
                weight: 50,
                upstreams: vec![UpstreamConfig {
                    address: b.to_string(),
                    ..UpstreamConfig::default()
                }],
            },
        ),
    ]);
    service.slot_pinning = Some(SlotPinningConfig {
        header: Some("x-vaelway-slot".into()),
        cookie: Some("slot".into()),
        allow_unhealthy: false,
    });
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();
    let response: serde_json::Value = client
        .get(proxy.url("/"))
        .header("x-vaelway-slot", "green")
        .header("cookie", "slot=blue")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response["headers"]["x-vaelway-slot"], "green");
    let health = proxy.engine.health.reports();
    assert_eq!(health[0].slots.len(), 2);
    let mut blue = 0;
    let mut green = 0;
    let snapshot = proxy.engine.snapshot();
    for _ in 0..100 {
        let selected = proxy
            .engine
            .health
            .select_slot_and_upstream(
                &snapshot.services["app"],
                &http::HeaderMap::new(),
                "127.0.0.1".parse().unwrap(),
            )
            .unwrap();
        if selected.slot == "blue" {
            blue += 1;
        } else {
            green += 1;
        }
    }
    assert_eq!((blue, green), (50, 50));
    let headers =
        http::HeaderMap::from_iter([(http::header::COOKIE, "slot=green".parse().unwrap())]);
    assert_eq!(
        proxy
            .engine
            .health
            .select_slot_and_upstream(
                &snapshot.services["app"],
                &headers,
                "127.0.0.1".parse().unwrap()
            )
            .unwrap()
            .slot,
        "green"
    );
    proxy.shutdown().await;
    backend_a.abort();
    backend_b.abort();
}

#[tokio::test]
async fn slot_pinning_header_and_cookie_without_retry() {
    async fn named_backend(
        label: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let app = axum::Router::new().fallback(move || async move { label });
            axum::serve(listener, app).await.unwrap();
        });
        (address, task)
    }
    let (a, backend_a) = named_backend("blue").await;
    let (b, backend_b) = named_backend("green").await;
    let mut config = common::config(a);
    let service = config.services.get_mut("app").unwrap();
    service.upstreams.clear();
    service.slots = BTreeMap::from([
        (
            "blue".into(),
            SlotConfig {
                weight: 50,
                upstreams: vec![UpstreamConfig {
                    address: a.to_string(),
                    ..UpstreamConfig::default()
                }],
            },
        ),
        (
            "green".into(),
            SlotConfig {
                weight: 50,
                upstreams: vec![UpstreamConfig {
                    address: b.to_string(),
                    ..UpstreamConfig::default()
                }],
            },
        ),
    ]);
    service.slot_pinning = Some(SlotPinningConfig {
        header: Some("x-vaelway-slot".into()),
        cookie: Some("slot".into()),
        allow_unhealthy: false,
    });
    // Regression: with retry disabled the request headers were moved out
    // before slot selection, so pinning saw an empty header map.
    config.routes.get_mut("app").unwrap().retry = None;
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();
    for _ in 0..5 {
        let by_header = client
            .get(proxy.url("/"))
            .header("x-vaelway-slot", "green")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(by_header, "green");
        let by_cookie = client
            .get(proxy.url("/"))
            .header("cookie", "slot=blue")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(by_cookie, "blue");
    }
    proxy.shutdown().await;
    backend_a.abort();
    backend_b.abort();
}

#[tokio::test]
async fn idempotent_retry_and_circuit_breaker_trip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let app = axum::Router::new().fallback(move || {
            let count = counter.fetch_add(1, Ordering::Relaxed);
            async move {
                if count == 0 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                }
            }
        });
        axum::serve(listener, app).await.unwrap();
    });
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().retry = Some(RetryConfig {
        base_delay: Duration::from_millis(1).into(),
        ..RetryConfig::default()
    });
    let proxy = common::Running::new(config.clone()).await;
    assert_eq!(reqwest::get(proxy.url("/")).await.unwrap().status(), 200);
    assert_eq!(count.load(Ordering::Relaxed), 2);
    config.routes.get_mut("app").unwrap().retry = None;
    config.services.get_mut("app").unwrap().circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 1,
        break_duration: Duration::from_secs(60).into(),
    });
    // A policy change must rebuild the breaker state.
    config.services.get_mut("app").unwrap().upstreams[0].address = "127.0.0.1:1".into();
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 2))
        .unwrap();
    assert_eq!(reqwest::get(proxy.url("/")).await.unwrap().status(), 502);
    assert_eq!(
        proxy.engine.health.reports()[0].slots[0].upstreams[0].circuit_state,
        "open"
    );
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn h2c_grpc_preserves_headers_and_trailers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
            assert_eq!(request.version(), http::Version::HTTP_2);
            assert_eq!(request.headers()["content-type"], "application/grpc");
            let collected = request.into_body().collect().await.unwrap();
            assert_eq!(collected.to_bytes(), "ping");
            let trailers = http::HeaderMap::from_iter([(
                "grpc-status".parse::<http::HeaderName>().unwrap(),
                "0".parse().unwrap(),
            )]);
            let body = StreamBody::new(futures_util::stream::iter([
                Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"pong"))),
                Ok(Frame::trailers(trailers)),
            ]));
            Ok::<_, Infallible>(
                Response::builder()
                    .header("content-type", "application/grpc")
                    .body(body)
                    .unwrap(),
            )
        });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    });
    let mut config = common::config(address);
    config.services.get_mut("app").unwrap().protocol = UpstreamProtocol::Grpc;
    let proxy = common::Running::new(config).await;
    let stream = TcpStream::connect(proxy.address).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    let driver = tokio::spawn(connection);
    let request = Request::builder()
        .uri(proxy.url("/echo"))
        .header("content-type", "application/grpc")
        .body(Full::new(Bytes::from_static(b"ping")))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.headers()["content-type"], "application/grpc");
    let collected = response.into_body().collect().await.unwrap();
    assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
    assert_eq!(collected.to_bytes(), "pong");
    drop(sender);
    driver.abort();
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn websocket_upgrade_bidirectional_echo() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|mut request: Request<hyper::body::Incoming>| async move {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut stream = TokioIo::new(upgrade.await.unwrap());
                let mut bytes = [0; 4];
                stream.read_exact(&mut bytes).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
            });
            Ok::<_, Infallible>(
                Response::builder()
                    .status(101)
                    .header("connection", "upgrade")
                    .header("upgrade", "websocket")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await
            .unwrap();
    });
    let proxy = common::Running::new(common::config(address)).await;
    let stream = TcpStream::connect(proxy.address).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    let request = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 101);
    let mut tunnel = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
    tunnel.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    tokio::time::timeout(Duration::from_secs(2), tunnel.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"ping");
    drop(tunnel);
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn graceful_shutdown_finishes_in_flight_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let signal = started.clone();
    let backend = tokio::spawn(async move {
        let app = axum::Router::new().fallback(move || {
            let signal = signal.clone();
            async move {
                signal.notify_one();
                tokio::time::sleep(Duration::from_millis(100)).await;
                "complete"
            }
        });
        axum::serve(listener, app).await.unwrap();
    });
    let proxy = common::Running::new(common::config(address)).await;
    let url = proxy.url("/");
    let request =
        tokio::spawn(async move { reqwest::get(url).await.unwrap().text().await.unwrap() });
    started.notified().await;
    proxy.stop.send(true).unwrap();
    assert_eq!(request.await.unwrap(), "complete");
    proxy.engine.wait_for_shutdown().await.unwrap();
    assert!(!proxy.engine.snapshot_status().await.listeners[0].listening);
    assert_eq!(
        proxy.engine.snapshot_status().await.listeners[0].active_connections,
        0
    );
    backend.abort();
}

#[tokio::test]
async fn https_downstream_and_upstream_http2_security_headers_and_trace_context() {
    common::ring();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let resolver = Arc::new(vaelway_tls::DynamicCertResolver::new_ring());
    let cert = vaelway_tls::DevCa::generate_self_signed(&["localhost".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&cert).unwrap();
    let tls = resolver
        .build_server_config(&vaelway_core::config::TlsConfig::default(), false)
        .unwrap();
    let backend = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let stream = tokio_rustls::TlsAcceptor::from(tls)
            .accept(stream)
            .await
            .unwrap();
        let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
            assert_eq!(request.version(), http::Version::HTTP_2);
            let trace = request.headers()["traceparent"].to_str().unwrap();
            assert!(trace.starts_with("00-0123456789abcdef0123456789abcdef-"));
            assert_eq!(request.headers()["tracestate"], "test=value");
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"secure"))))
        });
        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    });
    let mut config = common::config(address);
    let listener = config.listeners.get_mut("test").unwrap();
    listener.protocol = vaelway_core::config::ListenerProtocol::Https;
    listener.tls = true;
    listener.h2c = false;
    let service = config.services.get_mut("app").unwrap();
    service.protocol = UpstreamProtocol::Https;
    service.tls_upstream.insecure_skip_verify = true;
    service.tls_upstream.server_name = Some("localhost".into());
    let route = config.routes.get_mut("app").unwrap();
    route.security_headers = Some(vaelway_core::config::SecurityHeadersConfig::default());
    route
        .response_headers
        .set
        .insert("x-response".into(), "added".into());
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let response = client
        .get(format!("https://{}/", proxy.address))
        .header(
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
        )
        .header("tracestate", "test=value")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    assert_eq!(
        response.headers()["strict-transport-security"],
        "max-age=31536000"
    );
    assert_eq!(response.headers()["x-response"], "added");
    assert_eq!(response.text().await.unwrap(), "secure");
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one live engine exercises approve+deny"
)]
async fn on_demand_tls_ask_approves_and_denies_handshakes() {
    common::ring();
    // Local Dev CA (issuer + client trust anchor).
    let dir = tempfile::TempDir::new().unwrap();
    let dev_ca = Arc::new(
        vaelway_tls::DevCa::load_or_create(
            dir.path(),
            &vaelway_core::config::DevCaConfig {
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let ca_path = dir.path().join("dev-ca.crt.pem");

    // Local `ask` mock: 200 only for tenant.example.com.
    let ask_count = Arc::new(AtomicUsize::new(0));
    let ask_counter = ask_count.clone();
    let ask_app = axum::Router::new().route(
        "/ask",
        axum::routing::get(
            move |axum::extract::Query(q): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >| {
                let counter = ask_counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    if q.get("domain").map(String::as_str) == Some("tenant.example.com") {
                        axum::http::StatusCode::OK
                    } else {
                        axum::http::StatusCode::FORBIDDEN
                    }
                }
            },
        ),
    );
    let ask_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ask_addr = ask_listener.local_addr().unwrap();
    let ask_server = tokio::spawn(async move {
        axum::serve(ask_listener, ask_app).await.unwrap();
    });

    let (backend_addr, backend) = common::backend().await;
    let mut config = common::config(backend_addr);
    {
        let listener = config.listeners.get_mut("test").unwrap();
        listener.protocol = ListenerProtocol::Https;
        listener.tls = true;
        listener.h2c = false;
        listener.http2 = false;
    }
    let resolver = Arc::new(vaelway_tls::DynamicCertResolver::new_ring());
    let store: Arc<dyn vaelway_core::traits::CertificateStore> =
        Arc::new(vaelway_tls::MemoryCertificateStore::new());
    let ctrl = Arc::new(vaelway_tls::OnDemandController::new(
        resolver.clone(),
        store,
    ));
    ctrl.configure(
        vaelway_core::config::OnDemandTlsConfig {
            enabled: true,
            ask_url: Some(format!("http://{ask_addr}/ask")),
            allow_insecure_http: true,
            ..Default::default()
        },
        Arc::new(vaelway_tls::DevCaOnDemandIssuer::new(dev_ca)),
        None,
        true,
    )
    .unwrap();

    let snapshot = common::snapshot(config, 1);
    let health = Arc::new(vaelway_proxy::HealthRegistry::new(snapshot.clone()));
    let engine = Arc::new(
        vaelway_proxy::ProxyEngine::new(
            snapshot,
            resolver,
            health,
            Arc::new(vaelway_deploy::SlotOutcomeRecorder::new()),
            Arc::new(vaelway_tls::AcmeChallengeRegistry::new()),
            Arc::new(vaelway_observability::AccessLogger::noop()),
            Arc::new(vaelway_observability::OtlpSpanExporter::disabled()),
        )
        .unwrap()
        .with_on_demand(ctrl),
    );
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let listeners = engine.start_listeners(receiver).await.unwrap();
    let proxy_addr = listeners[0].bind;

    let client_cfg = vaelway_tls::build_upstream_tls_config_with_alpn(
        &UpstreamTlsConfig {
            ca_pem: Some(ca_path),
            ..Default::default()
        },
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);

    // Approved SNI: ask (200) -> Dev CA issuance -> verified HTTPS GET.
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            rustls_pki_types::ServerName::try_from("tenant.example.com".to_owned()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: tenant.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tls_stream.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");

    // Denied SNI: ask (403) -> handshake fails cleanly.
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let denied = connector
        .connect(
            rustls_pki_types::ServerName::try_from("denied.example.com".to_owned()).unwrap(),
            tcp,
        )
        .await;
    assert!(denied.is_err(), "denied SNI must fail the TLS handshake");
    assert_eq!(ask_count.load(Ordering::SeqCst), 2);

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), engine.wait_for_shutdown())
        .await
        .unwrap()
        .unwrap();
    backend.abort();
    ask_server.abort();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one live engine exercises the ALPN bypass denial"
)]
async fn on_demand_acme_alpn_plus_h2_cannot_bypass_ask_with_fallback() {
    common::ring();
    let dev_ca = Arc::new(
        vaelway_tls::DevCa::generate(&vaelway_core::config::DevCaConfig::default()).unwrap(),
    );
    let ask_count = Arc::new(AtomicUsize::new(0));
    let ask_counter = ask_count.clone();
    let ask_app = axum::Router::new().route(
        "/ask",
        axum::routing::get(move || {
            let counter = ask_counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::FORBIDDEN
            }
        }),
    );
    let ask_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ask_addr = ask_listener.local_addr().unwrap();
    let ask_server = tokio::spawn(async move {
        axum::serve(ask_listener, ask_app).await.unwrap();
    });

    let (backend_addr, backend) = common::backend().await;
    let mut config = common::config(backend_addr);
    {
        let listener = config.listeners.get_mut("test").unwrap();
        listener.protocol = ListenerProtocol::Https;
        listener.tls = true;
        listener.h2c = false;
        listener.http2 = true;
    }
    config.tls.fallback_self_signed = true;
    config.acme.enabled = true;
    config.acme.email = Some("admin@example.com".into());
    config.acme.agree_tos = true;

    let resolver = Arc::new(vaelway_tls::DynamicCertResolver::new_ring());
    let fallback = vaelway_tls::DevCa::generate_self_signed(&["localhost".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&fallback).unwrap();
    let store: Arc<dyn vaelway_core::traits::CertificateStore> =
        Arc::new(vaelway_tls::MemoryCertificateStore::new());
    let ctrl = Arc::new(vaelway_tls::OnDemandController::new(
        resolver.clone(),
        store,
    ));
    ctrl.configure(
        vaelway_core::config::OnDemandTlsConfig {
            enabled: true,
            ask_url: Some(format!("http://{ask_addr}/ask")),
            allow_insecure_http: true,
            ..Default::default()
        },
        Arc::new(vaelway_tls::DevCaOnDemandIssuer::new(dev_ca)),
        None,
        true,
    )
    .unwrap();

    let snapshot = common::snapshot(config, 1);
    let health = Arc::new(vaelway_proxy::HealthRegistry::new(snapshot.clone()));
    let engine = Arc::new(
        vaelway_proxy::ProxyEngine::new(
            snapshot,
            resolver,
            health,
            Arc::new(vaelway_deploy::SlotOutcomeRecorder::new()),
            Arc::new(vaelway_tls::AcmeChallengeRegistry::new()),
            Arc::new(vaelway_observability::AccessLogger::noop()),
            Arc::new(vaelway_observability::OtlpSpanExporter::disabled()),
        )
        .unwrap()
        .with_on_demand(ctrl),
    );
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let listeners = engine.start_listeners(receiver).await.unwrap();
    let proxy_addr = listeners[0].bind;

    // ALPN ["acme-tls/1", "h2"] is NOT sole-ALPN ACME: the ask hook must
    // run and deny, even though a fallback cert is installed.
    let client_cfg = vaelway_tls::build_upstream_tls_config_with_alpn(
        &UpstreamTlsConfig {
            insecure_skip_verify: true,
            ..Default::default()
        },
        vec![b"acme-tls/1".to_vec(), b"h2".to_vec()],
    )
    .unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let denied = connector
        .connect(
            rustls_pki_types::ServerName::try_from("denied.example.com".to_owned()).unwrap(),
            tcp,
        )
        .await;
    assert!(
        denied.is_err(),
        "acme-tls/1+h2 must not bypass ask via fallback cert"
    );
    assert!(ask_count.load(Ordering::SeqCst) >= 1, "ask hook must run");

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), engine.wait_for_shutdown())
        .await
        .unwrap()
        .unwrap();
    backend.abort();
    ask_server.abort();
}

#[test]
fn routing_priority_methods_headers_and_host_precedence() {
    let mut config = common::config("127.0.0.1:1".parse().unwrap());
    config.routes.clear();
    for (name, hosts, paths, priority, methods) in [
        (
            "exact",
            vec!["api.example.com"],
            vec!["/static"],
            0,
            vec!["GET"],
        ),
        (
            "dynamic",
            vec!["api.example.com"],
            vec!["/{name}"],
            10,
            vec!["POST"],
        ),
        ("wildcard", vec!["*.example.com"], vec!["/"], 100, vec![]),
        ("fallback", vec!["*"], vec!["/"], 0, vec![]),
    ] {
        let mut route = vaelway_core::config::HttpRouteConfig::for_service("app");
        route.hosts = hosts.into_iter().map(str::to_owned).collect();
        route.paths = paths.into_iter().map(str::to_owned).collect();
        route.methods = methods.into_iter().map(str::to_owned).collect();
        route.priority = priority;
        config.routes.insert(name.into(), route);
    }
    config.routes.get_mut("dynamic").unwrap().headers.insert(
        "x-select".into(),
        vaelway_core::config::HeaderMatch::Rule {
            exact: None,
            prefix: Some("yes".into()),
            present: Some(true),
        },
    );
    let router = vaelway_proxy::CompiledRouter::new(common::snapshot(config, 1)).unwrap();
    let mut headers = http::HeaderMap::new();
    assert_eq!(
        router
            .route("API.EXAMPLE.COM", "/static", &http::Method::GET, &headers)
            .unwrap()
            .name,
        "exact"
    );
    assert!(
        router
            .route("api.example.com", "/static", &http::Method::POST, &headers)
            .is_none()
    );
    headers.insert("x-select", "yes-please".parse().unwrap());
    assert_eq!(
        router
            .route("api.example.com", "/static", &http::Method::POST, &headers)
            .unwrap()
            .name,
        "dynamic"
    );
    assert_eq!(
        router
            .route("other.example.com", "/", &http::Method::GET, &headers)
            .unwrap()
            .name,
        "wildcard"
    );
    assert_eq!(
        router
            .route("elsewhere.test", "/", &http::Method::GET, &headers)
            .unwrap()
            .name,
        "fallback"
    );
}

#[test]
fn trusted_proxy_walk_ignores_spoofed_leftmost_client() {
    let mut headers = http::HeaderMap::from_iter([
        (
            "x-forwarded-for".parse::<http::HeaderName>().unwrap(),
            "1.2.3.4, 192.0.2.4, 10.0.0.2".parse().unwrap(),
        ),
        ("forwarded".parse().unwrap(), "for=trusted".parse().unwrap()),
    ]);
    let peer = "10.0.0.1".parse().unwrap();
    let client = vaelway_proxy::l7::forwarded_headers(
        &mut headers,
        peer,
        &["10.0.0.0/8".parse().unwrap()],
        false,
        "example.com",
    );
    assert_eq!(client, "192.0.2.4".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(
        headers["x-forwarded-for"],
        "1.2.3.4, 192.0.2.4, 10.0.0.2, 10.0.0.1"
    );
    assert!(!headers.contains_key("forwarded"));
    let client = vaelway_proxy::l7::forwarded_headers(
        &mut headers,
        "203.0.113.2".parse().unwrap(),
        &[],
        true,
        "example.com",
    );
    assert_eq!(client, "203.0.113.2".parse::<std::net::IpAddr>().unwrap());
    assert!(!headers.contains_key("forwarded"));
    assert_eq!(headers["x-forwarded-proto"], "https");
}

#[tokio::test]
async fn retry_body_above_buffer_cap_streams_once_instead_of_rejecting() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().retry = Some(RetryConfig {
        max_buffered_body_bytes: 4.into(),
        ..RetryConfig::default()
    });
    let proxy = common::Running::new(config).await;
    let response: serde_json::Value = reqwest::Client::new()
        .put(proxy.url("/"))
        .body("larger-than-cap")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response["body"], "larger-than-cap");
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn bulkhead_bounds_queue_and_releases_after_response_completion() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let signal = started.clone();
    let backend_gate = gate.clone();
    let backend = tokio::spawn(async move {
        let app = axum::Router::new().fallback(move || {
            let signal = signal.clone();
            let gate = backend_gate.clone();
            async move {
                signal.notify_one();
                gate.acquire().await.unwrap().forget();
                "complete"
            }
        });
        axum::serve(listener, app).await.unwrap();
    });
    let mut config = common::config(address);
    config.services.get_mut("app").unwrap().bulkhead = Some(vaelway_core::config::BulkheadConfig {
        max_in_flight: 1,
        max_queue: 1,
    });
    let proxy = common::Running::new(config).await;
    let url = proxy.url("/");
    let first_url = url.clone();
    let first =
        tokio::spawn(async move { reqwest::get(first_url).await.unwrap().text().await.unwrap() });
    started.notified().await;
    let second_url = url.clone();
    let second = tokio::spawn(async move {
        reqwest::get(second_url)
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(reqwest::get(url).await.unwrap().status(), 503);
    assert!(!second.is_finished());
    gate.add_permits(2);
    assert_eq!(first.await.unwrap(), "complete");
    assert_eq!(second.await.unwrap(), "complete");
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn upgraded_tunnel_is_counted_and_cancelled_at_drain_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|mut request: Request<hyper::body::Incoming>| async move {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut stream = TokioIo::new(upgrade.await.unwrap());
                let mut byte = [0];
                let _ = stream.read(&mut byte).await;
            });
            Ok::<_, Infallible>(
                Response::builder()
                    .status(101)
                    .header("connection", "upgrade")
                    .header("upgrade", "websocket")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await
            .unwrap();
    });
    let mut config = common::config(address);
    config.listeners.get_mut("test").unwrap().drain_timeout = Duration::from_millis(50).into();
    let proxy = common::Running::new(config).await;
    let stream = TcpStream::connect(proxy.address).await.unwrap();
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(driver.with_upgrades());
    let request = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut response = sender.send_request(request).await.unwrap();
    let mut tunnel = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
    assert_eq!(
        proxy.engine.snapshot_status().await.listeners[0].active_connections,
        1
    );
    proxy.shutdown().await;
    let mut byte = [0];
    assert_eq!(tunnel.read(&mut byte).await.unwrap(), 0);
    assert_eq!(
        proxy.engine.snapshot_status().await.listeners[0].active_connections,
        0
    );
    backend.abort();
}

#[tokio::test]
async fn global_pre_tls_ip_filter_drops_before_tls_handshake() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.listeners.get_mut("test").unwrap().tls = true;
    config.listeners.get_mut("test").unwrap().h2c = false;
    config.ip_lists.insert(
        "blocked".into(),
        IpListConfig::Inline {
            cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    config.security.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["blocked".into()],
        ..IpFilterConfig::default()
    });
    config.security.ip_filter_use_forwarded_ip = false;

    let proxy = common::Running::new(config).await;
    proxy
        .engine
        .ip_lists()
        .upsert_list("blocked", IpListSourceKind::Inline, 10, false);
    proxy
        .engine
        .ip_lists()
        .update_compiled("blocked", &["127.0.0.1/32".parse().unwrap()], None, 1)
        .unwrap();

    // Denied peer is dropped pre-TLS before any ServerHello bytes are written.
    let mut raw = TcpStream::connect(proxy.address).await.unwrap();
    let _ = raw
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 1, 0, 0, 1, 0])
        .await;
    let mut buf = [0_u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), raw.read(&mut buf))
        .await
        .unwrap()
    {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected immediate pre-TLS drop, got {other:?}"),
    }

    // Removing the IP from the list allows normal TLS + HTTP traffic.
    proxy
        .engine
        .ip_lists()
        .update_compiled("blocked", &[], None, 2)
        .unwrap();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let res = client
        .get(format!("https://{}/", proxy.address))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn global_forwarded_ip_filter_and_trusted_proxies_lists() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.ip_lists.insert(
        "edge_proxies".into(),
        IpListConfig::Inline {
            cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    config.ip_lists.insert(
        "banned_clients".into(),
        IpListConfig::Inline {
            cidrs: vec!["198.51.100.5/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    config.security.trusted_proxies_lists = vec!["edge_proxies".into()];
    config.security.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["banned_clients".into()],
        ..IpFilterConfig::default()
    });
    config.security.ip_filter_use_forwarded_ip = true;

    let proxy = common::Running::new(config).await;
    let lists = proxy.engine.ip_lists();
    lists.upsert_list("edge_proxies", IpListSourceKind::Inline, 10, false);
    lists
        .update_compiled("edge_proxies", &["127.0.0.1/32".parse().unwrap()], None, 1)
        .unwrap();
    lists.upsert_list("banned_clients", IpListSourceKind::Inline, 10, false);
    lists
        .update_compiled(
            "banned_clients",
            &["198.51.100.5/32".parse().unwrap()],
            None,
            1,
        )
        .unwrap();

    let client = reqwest::Client::new();
    let denied = client
        .get(proxy.url("/"))
        .header("x-forwarded-for", "198.51.100.5")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let allowed = client
        .get(proxy.url("/"))
        .header("x-forwarded-for", "198.51.100.6")
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);
    let body: serde_json::Value = allowed.json().await.unwrap();
    assert_eq!(
        body["headers"]["x-forwarded-for"],
        "198.51.100.6, 127.0.0.1"
    );

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn route_named_allow_and_deny_lists() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    config.ip_lists.insert(
        "partners".into(),
        IpListConfig::Inline {
            cidrs: vec!["198.51.100.0/24".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    config.ip_lists.insert(
        "revoked".into(),
        IpListConfig::Inline {
            cidrs: vec!["198.51.100.99/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    config.routes.get_mut("app").unwrap().ip_filter = Some(IpFilterConfig {
        allow_lists: vec!["partners".into()],
        deny_lists: vec!["revoked".into()],
        ..IpFilterConfig::default()
    });

    let proxy = common::Running::new(config).await;
    let lists = proxy.engine.ip_lists();
    lists.upsert_list("partners", IpListSourceKind::Inline, 10, false);
    lists
        .update_compiled("partners", &["198.51.100.0/24".parse().unwrap()], None, 1)
        .unwrap();
    lists.upsert_list("revoked", IpListSourceKind::Inline, 10, false);
    lists
        .update_compiled("revoked", &["198.51.100.99/32".parse().unwrap()], None, 1)
        .unwrap();

    let client = reqwest::Client::new();
    let ok = client
        .get(proxy.url("/"))
        .header("x-forwarded-for", "198.51.100.10")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    let revoked = client
        .get(proxy.url("/"))
        .header("x-forwarded-for", "198.51.100.99")
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);

    let unlisted = client
        .get(proxy.url("/"))
        .header("x-forwarded-for", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted.status(), StatusCode::FORBIDDEN);

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn proxy_protocol_untrusted_peer_closed_immediately_on_l7() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.listeners.get_mut("test").unwrap().proxy_protocol = ProxyProtocolInboundConfig {
        enabled: true,
        // 127.0.0.1 is NOT in 198.51.100.0/24
        trusted_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
        ..Default::default()
    };

    let proxy = common::Running::new(config).await;
    let mut stream = TcpStream::connect(proxy.address).await.unwrap();
    let header = encode_outbound_header(
        ProxyProtocolVersion::V2,
        "203.0.113.10:12345".parse().unwrap(),
        proxy.address,
    )
    .unwrap();
    let _ = stream.write_all(&header).await;
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;

    let mut buf = [0_u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
    {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected immediate close for untrusted PROXY peer, got {other:?}"),
    }

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn proxy_protocol_inbound_v1_http_propagates_effective_peer() {
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.listeners.get_mut("test").unwrap().proxy_protocol = ProxyProtocolInboundConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    let route = config.routes.get_mut("app").unwrap();
    route.ip_filter = Some(IpFilterConfig {
        deny: vec!["203.0.113.99/32".parse().unwrap()],
        ..Default::default()
    });
    route.rate_limit = Some(RateLimitConfig {
        per_minute: Some(1),
        ..Default::default()
    });

    let proxy = common::Running::new(config).await;

    let send_http_v1 = |client_ip: &str, port: u16| {
        let addr = proxy.address;
        let client_addr: std::net::SocketAddr = format!("{client_ip}:{port}").parse().unwrap();
        async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let header =
                encode_outbound_header(ProxyProtocolVersion::V1, client_addr, addr).unwrap();
            stream.write_all(&header).await.unwrap();
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            out
        }
    };

    let denied = send_http_v1("203.0.113.99", 40001).await;
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");

    let ok_a = send_http_v1("203.0.113.10", 40002).await;
    assert!(ok_a.starts_with("HTTP/1.1 200"), "{ok_a}");
    assert!(
        ok_a.contains("\"x-forwarded-for\":\"203.0.113.10\""),
        "{ok_a}"
    );

    let limited_a = send_http_v1("203.0.113.10", 40003).await;
    assert!(limited_a.starts_with("HTTP/1.1 429"), "{limited_a}");

    let ok_b = send_http_v1("203.0.113.11", 40004).await;
    assert!(ok_b.starts_with("HTTP/1.1 200"), "{ok_b}");
    assert!(
        ok_b.contains("\"x-forwarded-for\":\"203.0.113.11\""),
        "{ok_b}"
    );

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn proxy_protocol_inbound_v2_https_propagates_effective_peer() {
    let (address, backend) = common::backend().await;
    let mut tls_config = common::config(address);
    {
        let listener = tls_config.listeners.get_mut("test").unwrap();
        listener.protocol = ListenerProtocol::Https;
        listener.tls = true;
        listener.h2c = false;
        listener.proxy_protocol = ProxyProtocolInboundConfig {
            enabled: true,
            trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            ..Default::default()
        };
    }

    let tls_proxy = common::Running::new(tls_config).await;
    let connector = tokio_rustls::TlsConnector::from(
        build_upstream_tls_config(&UpstreamTlsConfig {
            insecure_skip_verify: true,
            ..Default::default()
        })
        .unwrap(),
    );
    let mut tcp = TcpStream::connect(tls_proxy.address).await.unwrap();
    let v2 = encode_outbound_header(
        ProxyProtocolVersion::V2,
        "203.0.113.20:51234".parse().unwrap(),
        tls_proxy.address,
    )
    .unwrap();
    tcp.write_all(&v2).await.unwrap();
    let mut tls_stream = connector
        .connect(
            rustls_pki_types::ServerName::try_from("localhost".to_owned()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    tls_stream
        .write_all(b"GET /tls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tls_out = String::new();
    tls_stream.read_to_string(&mut tls_out).await.unwrap();
    assert!(tls_out.starts_with("HTTP/1.1 200"), "{tls_out}");
    assert!(
        tls_out.contains("\"x-forwarded-for\":\"203.0.113.20\""),
        "{tls_out}"
    );
    assert!(
        tls_out.contains("\"x-forwarded-proto\":\"https\""),
        "{tls_out}"
    );

    tls_proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn proxy_protocol_outbound_l7_does_not_pool_across_client_ips() {
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_srv = conn_count.clone();
    let pp_cfg = ProxyProtocolInboundConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };

    let backend_task = tokio::spawn(async move {
        loop {
            let (mut stream, peer) = backend_listener.accept().await.unwrap();
            let local = stream.local_addr().unwrap();
            let pp_cfg = pp_cfg.clone();
            let conn_num = conn_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let parsed = read_inbound_header(&mut stream, peer, local, &pp_cfg)
                    .await
                    .unwrap();
                let seen_peer = parsed.effective_peer;
                let prefixed = PrefixedStream::new(parsed.leftover, stream);
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                    let body = serde_json::json!({
                        "conn": conn_num,
                        "proxy_peer": seen_peer.to_string(),
                    })
                    .to_string();
                    Ok::<_, Infallible>(Response::new(
                        Full::new(Bytes::from(body))
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    ))
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .http1_only()
                    .serve_connection(TokioIo::new(prefixed), svc)
                    .await;
            });
        }
    });

    let mut config = common::config(backend_addr);
    config.listeners.get_mut("test").unwrap().proxy_protocol = ProxyProtocolInboundConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    config.services.get_mut("app").unwrap().proxy_protocol_out = Some(ProxyProtocolVersion::V2);

    let proxy = common::Running::new(config).await;

    for (expected_conn, client_ip) in [(1, "203.0.113.1:41001"), (2, "203.0.113.2:41002")] {
        let mut stream = TcpStream::connect(proxy.address).await.unwrap();
        let client_addr: std::net::SocketAddr = client_ip.parse().unwrap();
        let header =
            encode_outbound_header(ProxyProtocolVersion::V2, client_addr, proxy.address).unwrap();
        stream.write_all(&header).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        assert!(raw.starts_with("HTTP/1.1 200"), "{raw}");
        let body_str = raw.split("\r\n\r\n").nth(1).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(parsed["conn"], expected_conn);
        assert_eq!(parsed["proxy_peer"], client_ip);
    }

    assert_eq!(conn_count.load(Ordering::SeqCst), 2);
    proxy.shutdown().await;
    backend_task.abort();
}

async fn spawn_cors_test_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = backend_listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    let mut res = Response::new(
                        Full::new(Bytes::from_static(b"{\"ok\":true}"))
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    );
                    res.headers_mut().insert(
                        http::header::VARY,
                        http::HeaderValue::from_static("Accept-Encoding"),
                    );
                    res.headers_mut().insert(
                        http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                        http::HeaderValue::from_static("https://stale.example"),
                    );
                    Ok::<_, Infallible>(res)
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, backend)
}

fn cors_test_config(address: std::net::SocketAddr, jwks: String) -> vaelway_core::VaelwayConfig {
    let mut config = common::config(address);
    config.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let route = config.routes.get_mut("app").unwrap();
    route.jwt_auth = Some(JwtAuthConfig {
        jwks_json: Some(jwks),
        issuer: Some("issuer".into()),
        audience: Some("api".into()),
        ..JwtAuthConfig::default()
    });
    route.ip_filter = Some(IpFilterConfig {
        deny: vec!["203.0.113.50/32".parse().unwrap()],
        ..IpFilterConfig::default()
    });
    route.cors = Some(CorsConfig {
        enabled: true,
        allow_origins: vec!["https://*.example.com".to_owned()],
        allow_methods: vec!["GET".to_owned(), "POST".to_owned(), "OPTIONS".to_owned()],
        allow_headers: vec!["Authorization".to_owned(), "Content-Type".to_owned()],
        expose_headers: vec!["X-Request-Id".to_owned()],
        allow_credentials: true,
        max_age: Some(ConfigDuration::from_secs(3600)),
        allow_private_network: true,
    });
    config
}

#[tokio::test]
async fn route_cors_preflight_respects_ip_filter_and_bypasses_jwt_auth() {
    let (address, backend) = spawn_cors_test_backend().await;
    let (jwks, _) = signed_token();
    let proxy = common::Running::new(cors_test_config(address, jwks)).await;
    let client = reqwest::Client::new();

    // Preflight OPTIONS succeeds with 204 without Authorization header on jwt_auth route.
    let preflight = client
        .request(http::Method::OPTIONS, proxy.url("/"))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .header(
            "access-control-request-headers",
            "authorization, content-type",
        )
        .header("access-control-request-private-network", "true")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert_eq!(
        preflight.headers()["access-control-allow-credentials"],
        "true"
    );
    assert_eq!(preflight.headers()["access-control-max-age"], "3600");
    assert_eq!(
        preflight.headers()["access-control-allow-headers"],
        "Authorization, Content-Type"
    );
    assert_eq!(
        preflight.headers()["access-control-allow-private-network"],
        "true"
    );
    let vary = preflight.headers()["vary"].to_str().unwrap();
    assert!(vary.contains("Origin"), "{vary}");
    assert!(vary.contains("Access-Control-Request-Method"), "{vary}");
    assert!(vary.contains("Access-Control-Request-Headers"), "{vary}");

    // Unlisted origin gets 204 with NO Access-Control-Allow-Origin, preserving Vary: Origin.
    let unlisted = client
        .request(http::Method::OPTIONS, proxy.url("/"))
        .header("origin", "https://evil-example.com")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted.status(), StatusCode::NO_CONTENT);
    assert!(
        !unlisted
            .headers()
            .contains_key("access-control-allow-origin")
    );
    assert!(
        unlisted.headers()["vary"]
            .to_str()
            .unwrap()
            .contains("Origin")
    );

    // Denied IP (ip_filter) still returns bare 403 even on preflight OPTIONS.
    let denied = client
        .request(http::Method::OPTIONS, proxy.url("/"))
        .header("x-forwarded-for", "203.0.113.50")
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key("access-control-allow-origin"));

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn route_cors_non_preflight_applies_to_auth_upstream_and_error_responses() {
    let (address, backend) = spawn_cors_test_backend().await;
    let (jwks, token) = signed_token();
    let config = cors_test_config(address, jwks);
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();

    // Non-preflight 401 (from jwt_auth) includes CORS headers for allowed origin.
    let unauth = client
        .get(proxy.url("/"))
        .header("origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert_eq!(
        unauth.headers()["access-control-expose-headers"],
        "X-Request-Id"
    );
    assert_eq!(unauth.headers()["access-control-allow-credentials"], "true");
    assert_eq!(unauth.headers()["vary"], "Origin");

    // Non-preflight 200 replaces conflicting upstream CORS header and preserves Vary: Accept-Encoding.
    let ok = client
        .get(proxy.url("/"))
        .header("origin", "https://api.example.com")
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let acao: Vec<_> = ok
        .headers()
        .get_all("access-control-allow-origin")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(acao, vec!["https://api.example.com"]);
    assert_eq!(
        ok.headers()["access-control-expose-headers"],
        "X-Request-Id"
    );
    assert_eq!(ok.headers()["access-control-allow-credentials"], "true");
    assert_eq!(ok.headers()["vary"], "Accept-Encoding, Origin");

    // Unlisted origin strips upstream CORS header while preserving Vary.
    let ok_unlisted = client
        .get(proxy.url("/"))
        .header("origin", "https://evil-example.com")
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_unlisted.status(), StatusCode::OK);
    assert!(
        !ok_unlisted
            .headers()
            .contains_key("access-control-allow-origin")
    );
    assert_eq!(ok_unlisted.headers()["vary"], "Accept-Encoding, Origin");

    // Non-preflight 502 (from dead upstream) also includes CORS headers.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let mut dead_cfg = config;
    dead_cfg.services.get_mut("app").unwrap().upstreams[0].address = dead_addr.to_string();
    proxy
        .engine
        .apply_snapshot(common::snapshot(dead_cfg, 2))
        .unwrap();
    let bad_gw = client
        .get(proxy.url("/"))
        .header("origin", "https://app.example.com")
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_gw.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        bad_gw.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert_eq!(
        bad_gw.headers()["access-control-expose-headers"],
        "X-Request-Id"
    );

    proxy.shutdown().await;
    backend.abort();
}

fn file_server_config(
    paths: Vec<String>,
    rewrite: Option<PathRewriteConfig>,
    file_server: FileServerConfig,
) -> vaelway_core::VaelwayConfig {
    let mut config = common::config("127.0.0.1:1".parse().unwrap());
    config.services.clear();
    config.routes.insert(
        "app".into(),
        HttpRouteConfig {
            paths,
            rewrite,
            file_server: Some(file_server),
            ..HttpRouteConfig::default()
        },
    );
    config
}

#[tokio::test]
async fn file_server_serves_mime_rewrite_index_cache_control_and_large_streaming() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(root.path().join("style.css"), "body{color:#000}").unwrap();
    std::fs::write(root.path().join("app.js"), "console.log(1);").unwrap();
    std::fs::write(root.path().join("blob.bin"), [0x00_u8, 0xff, 0x10]).unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("sub/index.html"), "<h2>sub</h2>").unwrap();
    let large: Vec<u8> = (0..(300 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    std::fs::write(root.path().join("large.wasm"), &large).unwrap();

    let config = file_server_config(
        vec![
            "/assets".into(),
            "/assets/".into(),
            "/assets/{*rest}".into(),
        ],
        Some(PathRewriteConfig {
            strip_prefix: Some("/assets".into()),
            ..Default::default()
        }),
        FileServerConfig {
            root: root.path().to_path_buf(),
            cache_control: Some("public, max-age=3600".into()),
            ..FileServerConfig::default()
        },
    );
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    for path in ["/assets", "/assets/"] {
        let home = client.get(proxy.url(path)).send().await.unwrap();
        assert_eq!(home.status(), StatusCode::OK, "path: {path}");
        assert_eq!(home.headers()["content-type"], "text/html; charset=utf-8");
        assert_eq!(home.headers()["cache-control"], "public, max-age=3600");
        assert_eq!(home.headers()["accept-ranges"], "bytes");
        assert_eq!(home.text().await.unwrap(), "<h1>home</h1>");
    }

    let sub = client.get(proxy.url("/assets/sub/")).send().await.unwrap();
    assert_eq!(sub.status(), StatusCode::OK);
    assert_eq!(sub.text().await.unwrap(), "<h2>sub</h2>");

    let css = client
        .get(proxy.url("/assets/style.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(css.headers()["content-type"], "text/css; charset=utf-8");

    let js = client
        .get(proxy.url("/assets/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        js.headers()["content-type"],
        "application/javascript; charset=utf-8"
    );

    let bin = client
        .get(proxy.url("/assets/blob.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(bin.headers()["content-type"], "application/octet-stream");

    let big = client
        .get(proxy.url("/assets/large.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), StatusCode::OK);
    assert_eq!(big.headers()["content-type"], "application/wasm");
    assert_eq!(big.bytes().await.unwrap().as_ref(), large.as_slice());

    proxy.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn file_server_rejects_escaping_symlinks_and_hidden_dotfiles() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "top-secret").unwrap();
    std::fs::write(root.path().join("index.html"), "spa-index").unwrap();
    std::fs::create_dir(root.path().join(".git")).unwrap();
    std::fs::write(root.path().join(".git/HEAD"), "ref: refs/heads/main").unwrap();
    std::fs::write(root.path().join(".env"), "KEY=val").unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("sub/.secret"), "hidden").unwrap();
    std::fs::create_dir(root.path().join(".well-known")).unwrap();
    std::fs::write(
        root.path().join(".well-known/security.txt"),
        "Contact: security@example.com",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        root.path().join("leak.txt"),
    )
    .unwrap();

    let config = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            fallback: Some("index.html".into()),
            hidden_files: false,
            ..FileServerConfig::default()
        },
    );
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();

    for blocked in [
        "/leak.txt",
        "/.git/HEAD",
        "/.env",
        "/sub/.secret",
        "/%2egit/HEAD",
        "/C:/Windows/win.ini",
        "/%43%3a/secret",
        "/C:secret.txt",
    ] {
        let res = client.get(proxy.url(blocked)).send().await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {blocked}"
        );
    }

    // With hidden_files = true, dotfiles work while escaping symlinks still 404.
    let mut visible = config;
    visible
        .routes
        .get_mut("app")
        .unwrap()
        .file_server
        .as_mut()
        .unwrap()
        .hidden_files = true;
    proxy
        .engine
        .apply_snapshot(common::snapshot(visible, 2))
        .unwrap();

    let well_known = client
        .get(proxy.url("/.well-known/security.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(well_known.status(), StatusCode::OK);
    assert_eq!(
        well_known.text().await.unwrap(),
        "Contact: security@example.com"
    );
    let leak = client.get(proxy.url("/leak.txt")).send().await.unwrap();
    assert_eq!(leak.status(), StatusCode::NOT_FOUND);

    proxy.shutdown().await;
}

#[tokio::test]
async fn file_server_precompressed_sidecars_and_conditional_head() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("app.js"), "plain-js").unwrap();
    std::fs::write(root.path().join("app.js.zst"), b"ZST-BYTES").unwrap();
    std::fs::write(root.path().join("app.js.br"), b"BR-BYTES").unwrap();
    std::fs::write(root.path().join("app.js.gz"), b"GZ-BYTES").unwrap();

    let config = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            precompressed: true,
            cache_control: Some("max-age=60".into()),
            ..FileServerConfig::default()
        },
    );
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    let zst = client
        .get(proxy.url("/app.js"))
        .header("accept-encoding", "gzip, br, zstd")
        .send()
        .await
        .unwrap();
    assert_eq!(zst.status(), StatusCode::OK);
    assert_eq!(zst.headers()["content-encoding"], "zstd");
    assert_eq!(
        zst.headers()["content-type"],
        "application/javascript; charset=utf-8"
    );
    assert_eq!(zst.headers()["vary"], "Accept-Encoding");
    let etag_zst = zst.headers()["etag"].to_str().unwrap().to_owned();
    assert!(etag_zst.ends_with("-zst\""), "{etag_zst}");
    assert_eq!(zst.bytes().await.unwrap().as_ref(), b"ZST-BYTES");

    let br = client
        .get(proxy.url("/app.js"))
        .header("accept-encoding", "zstd;q=0, br, gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(br.headers()["content-encoding"], "br");
    let etag_br = br.headers()["etag"].to_str().unwrap().to_owned();
    assert!(etag_br.ends_with("-br\""), "{etag_br}");
    assert_ne!(etag_br, etag_zst);
    assert_eq!(br.bytes().await.unwrap().as_ref(), b"BR-BYTES");

    let gz = client
        .get(proxy.url("/app.js"))
        .header("accept-encoding", "gzip;q=1.0, br;q=0.5")
        .send()
        .await
        .unwrap();
    assert_eq!(gz.headers()["content-encoding"], "gzip");
    let etag_gz = gz.headers()["etag"].to_str().unwrap().to_owned();
    assert!(etag_gz.ends_with("-gz\""), "{etag_gz}");
    assert_eq!(gz.bytes().await.unwrap().as_ref(), b"GZ-BYTES");

    let plain = client.get(proxy.url("/app.js")).send().await.unwrap();
    assert!(!plain.headers().contains_key("content-encoding"));
    assert_eq!(plain.headers()["vary"], "Accept-Encoding");
    let etag_plain = plain.headers()["etag"].to_str().unwrap().to_owned();
    let last_modified = plain.headers()["last-modified"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(etag_plain, etag_zst);
    assert_eq!(plain.text().await.unwrap(), "plain-js");

    // HEAD returns exact Content-Length with empty body.
    let head = client.head(proxy.url("/app.js")).send().await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-length"], "8");
    assert_eq!(head.headers()["accept-ranges"], "bytes");
    assert!(head.bytes().await.unwrap().is_empty());

    // Conditional GET: If-None-Match (strong + weak) and If-Modified-Since -> 304.
    let not_mod = client
        .get(proxy.url("/app.js"))
        .header("if-none-match", format!("W/{etag_plain}"))
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(not_mod.headers()["etag"], etag_plain);
    assert_eq!(not_mod.headers()["cache-control"], "max-age=60");
    assert_eq!(not_mod.headers()["vary"], "Accept-Encoding");
    assert!(not_mod.bytes().await.unwrap().is_empty());

    let ims = client
        .get(proxy.url("/app.js"))
        .header("if-modified-since", &last_modified)
        .send()
        .await
        .unwrap();
    assert_eq!(ims.status(), StatusCode::NOT_MODIFIED);

    let old_ims = client
        .get(proxy.url("/app.js"))
        .header("if-modified-since", "Thu, 01 Jan 1970 00:00:00 GMT")
        .send()
        .await
        .unwrap();
    assert_eq!(old_ims.status(), StatusCode::OK);

    proxy.shutdown().await;
}

#[tokio::test]
async fn file_server_byte_ranges_and_if_range() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("data.txt"), b"0123456789").unwrap();

    let config = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            ..FileServerConfig::default()
        },
    );
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    let full = client.get(proxy.url("/data.txt")).send().await.unwrap();
    let etag = full.headers()["etag"].to_str().unwrap().to_owned();

    let r1 = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=0-3")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r1.headers()["content-range"], "bytes 0-3/10");
    assert_eq!(r1.headers()["content-length"], "4");
    assert_eq!(r1.text().await.unwrap(), "0123");

    let r2 = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=4-")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r2.headers()["content-range"], "bytes 4-9/10");
    assert_eq!(r2.text().await.unwrap(), "456789");

    let r3 = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=-4")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r3.headers()["content-range"], "bytes 6-9/10");
    assert_eq!(r3.text().await.unwrap(), "6789");

    // Multi-range falls back to full 200 OK.
    let multi = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=0-1, 4-5")
        .send()
        .await
        .unwrap();
    assert_eq!(multi.status(), StatusCode::OK);
    assert_eq!(multi.text().await.unwrap(), "0123456789");

    // Out-of-bounds range returns 416 with Content-Range: bytes */10.
    let oob = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=99-105")
        .send()
        .await
        .unwrap();
    assert_eq!(oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(oob.headers()["content-range"], "bytes */10");
    assert!(oob.bytes().await.unwrap().is_empty());

    // If-Range matching serves 206; mismatched If-Range serves full 200.
    let ir_match = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(ir_match.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(ir_match.text().await.unwrap(), "0123");

    let ir_miss = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", "\"stale-etag\"")
        .send()
        .await
        .unwrap();
    assert_eq!(ir_miss.status(), StatusCode::OK);
    assert_eq!(ir_miss.text().await.unwrap(), "0123456789");

    // Duplicate If-Range headers fail closed to full 200 OK.
    let ir_dup = client
        .get(proxy.url("/data.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", &etag)
        .header("if-range", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(ir_dup.status(), StatusCode::OK);
    assert_eq!(ir_dup.text().await.unwrap(), "0123456789");

    proxy.shutdown().await;
}

#[tokio::test]
async fn file_server_if_none_match_wildcard_without_etag() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("data.txt"), b"0123456789").unwrap();

    let no_etag = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            etag: false,
            ..FileServerConfig::default()
        },
    );
    let proxy = common::Running::new(no_etag).await;
    let client = reqwest::Client::new();

    // With etag = false, If-None-Match: * still yields 304 Not Modified per RFC 9110 §13.1.2.
    let inm_star = client
        .get(proxy.url("/data.txt"))
        .header("if-none-match", "*")
        .send()
        .await
        .unwrap();
    assert_eq!(inm_star.status(), StatusCode::NOT_MODIFIED);
    assert!(!inm_star.headers().contains_key("etag"));

    let inm_other = client
        .get(proxy.url("/data.txt"))
        .header("if-none-match", "\"unrelated\"")
        .send()
        .await
        .unwrap();
    assert_eq!(inm_other.status(), StatusCode::OK);

    proxy.shutdown().await;
}

#[tokio::test]
async fn file_server_spa_fallback_method_guard_and_cors_preflight() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("index.html"), "<html>spa</html>").unwrap();

    let mut config = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            fallback: Some("index.html".into()),
            ..FileServerConfig::default()
        },
    );
    let route = config.routes.get_mut("app").unwrap();
    route.cors = Some(CorsConfig {
        allow_origins: vec!["https://app.example.com".into()],
        ..CorsConfig::default()
    });
    route.security_headers = Some(SecurityHeadersConfig {
        x_content_type_options: Some("nosniff".into()),
        ..SecurityHeadersConfig::default()
    });

    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    let spa = client
        .get(proxy.url("/app/dashboard/123"))
        .header("origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(spa.status(), StatusCode::OK);
    assert_eq!(spa.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(
        spa.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert_eq!(spa.headers()["x-content-type-options"], "nosniff");
    assert_eq!(spa.text().await.unwrap(), "<html>spa</html>");

    let post = client
        .post(proxy.url("/app/dashboard/123"))
        .header("origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(post.headers()["allow"], "GET, HEAD");
    assert_eq!(
        post.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );

    let preflight = client
        .request(http::Method::OPTIONS, proxy.url("/app/dashboard/123"))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );

    proxy.shutdown().await;
}

fn compression_payload() -> String {
    "vaelway-compression-payload/".repeat(150)
}

fn decompress(encoding: &str, bytes: &[u8]) -> Vec<u8> {
    use std::io::Read as _;
    match encoding {
        "gzip" => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(bytes)
                .read_to_end(&mut out)
                .unwrap();
            out
        }
        "br" => {
            let mut out = Vec::new();
            brotli::Decompressor::new(bytes, 4096)
                .read_to_end(&mut out)
                .unwrap();
            out
        }
        "zstd" => {
            // Dynamic zstd emits one frame per inner chunk (ruzstd's
            // pull-based encoder has no incremental Write API); decode the
            // concatenated-frame stream frame by frame.
            let mut source = bytes;
            let mut decoder = ruzstd::decoding::FrameDecoder::new();
            let mut out = Vec::new();
            while !source.is_empty() {
                decoder.reset(&mut source).unwrap();
                while !decoder.is_finished() || decoder.can_collect() > 0 {
                    decoder
                        .decode_blocks(
                            &mut source,
                            ruzstd::decoding::BlockDecodingStrategy::UptoBytes(1024 * 1024),
                        )
                        .unwrap();
                    decoder.collect_to_writer(&mut out).unwrap();
                }
            }
            out
        }
        other => panic!("unexpected encoding {other}"),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "table-driven compression fixture backend"
)]
async fn spawn_compression_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let payload = Bytes::from(compression_payload());
                    let mut res = match path.as_str() {
                        "/stream" => {
                            let frames = [
                                Ok::<_, Infallible>(Frame::data(Bytes::from(
                                    "chunk-one-".repeat(80),
                                ))),
                                Ok(Frame::data(Bytes::from("chunk-two-".repeat(80)))),
                                Ok(Frame::data(Bytes::from("chunk-three-".repeat(80)))),
                            ];
                            let mut res = Response::new(
                                StreamBody::new(futures_util::stream::iter(frames)).boxed_unsync(),
                            );
                            res.headers_mut().insert(
                                "content-type",
                                http::HeaderValue::from_static("text/plain"),
                            );
                            res
                        }
                        "/nocontent" => {
                            let mut res = Response::new(Full::new(Bytes::new()).boxed_unsync());
                            *res.status_mut() = StatusCode::NO_CONTENT;
                            res
                        }
                        "/notmodified" => {
                            let mut res = Response::new(Full::new(Bytes::new()).boxed_unsync());
                            *res.status_mut() = StatusCode::NOT_MODIFIED;
                            res.headers_mut().insert(
                                http::header::ETAG,
                                http::HeaderValue::from_static("\"abc123\""),
                            );
                            res
                        }
                        "/small" => {
                            let mut res = Response::new(
                                Full::new(Bytes::from_static(b"tiny")).boxed_unsync(),
                            );
                            res.headers_mut().insert(
                                http::header::CONTENT_TYPE,
                                http::HeaderValue::from_static("application/json"),
                            );
                            res
                        }
                        _ => Response::new(Full::new(payload.clone()).boxed_unsync()),
                    };
                    let content_type = match path.as_str() {
                        "/sse" => "text/event-stream",
                        "/image" => "image/png",
                        "/grpc" => "application/grpc",
                        "/stream" => "text/plain",
                        _ => "application/json",
                    };
                    if path != "/stream" {
                        res.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            http::HeaderValue::from_static(content_type),
                        );
                    }
                    match path.as_str() {
                        "/payload" => {
                            res.headers_mut().insert(
                                http::header::ETAG,
                                http::HeaderValue::from_static("\"abc123\""),
                            );
                            res.headers_mut().insert(
                                http::header::VARY,
                                http::HeaderValue::from_static("Origin"),
                            );
                        }
                        "/no-transform" => {
                            res.headers_mut().insert(
                                http::header::CACHE_CONTROL,
                                http::HeaderValue::from_static("no-transform"),
                            );
                        }
                        "/already" => {
                            res.headers_mut().insert(
                                http::header::CONTENT_ENCODING,
                                http::HeaderValue::from_static("gzip"),
                            );
                        }
                        _ => {}
                    }
                    Ok::<_, Infallible>(res)
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, task)
}

fn compression_config(address: std::net::SocketAddr) -> vaelway_core::VaelwayConfig {
    let mut config = common::config(address);
    let route = config.routes.get_mut("app").unwrap();
    route.compression = Some(CompressionConfig::default());
    route.cors = Some(CorsConfig {
        allow_origins: vec!["https://app.example.com".to_owned()],
        ..CorsConfig::default()
    });
    config
}

#[tokio::test]
async fn dynamic_compression_roundtrip_negotiation_headers_and_head_gate() {
    let (address, backend) = spawn_compression_backend().await;
    let proxy = common::Running::new(compression_config(address)).await;
    let client = reqwest::Client::new();
    let payload = compression_payload();

    // Default preference: zstd > br > gzip at equal client q.
    let res = client
        .get(proxy.url("/payload"))
        .header("accept-encoding", "gzip, br, zstd")
        .header("origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-encoding"], "zstd");
    assert!(!res.headers().contains_key("content-length"));
    assert_eq!(res.headers()["etag"], "W/\"abc123\"");
    let vary = res.headers()["vary"].to_str().unwrap();
    assert!(vary.contains("Accept-Encoding"), "{vary}");
    assert!(vary.contains("Origin"), "{vary}");
    let wire = res.bytes().await.unwrap();
    assert_eq!(decompress("zstd", &wire), payload.as_bytes());

    // br excluded, gzip selected.
    let res = client
        .get(proxy.url("/payload"))
        .header("accept-encoding", "zstd;q=0, gzip;q=1")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(res.headers()["etag"], "W/\"abc123\"");
    assert_eq!(
        decompress("gzip", &res.bytes().await.unwrap()),
        payload.as_bytes()
    );

    // Higher client q wins over server preference.
    let res = client
        .get(proxy.url("/payload"))
        .header("accept-encoding", "br;q=0.5, gzip;q=0.9")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(
        decompress("gzip", &res.bytes().await.unwrap()),
        payload.as_bytes()
    );

    // Brotli round-trip.
    let res = client
        .get(proxy.url("/payload"))
        .header("accept-encoding", "br")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "br");
    assert_eq!(
        decompress("br", &res.bytes().await.unwrap()),
        payload.as_bytes()
    );

    // No accepted encoding: uncompressed, but Vary: Accept-Encoding present.
    let res = client
        .get(proxy.url("/payload"))
        .header("accept-encoding", "")
        .send()
        .await
        .unwrap();
    assert!(!res.headers().contains_key("content-encoding"));
    assert!(
        res.headers()["vary"]
            .to_str()
            .unwrap()
            .contains("Accept-Encoding")
    );
    assert_eq!(res.text().await.unwrap(), payload);

    // HEAD is never compressed.
    let res = client
        .head(proxy.url("/payload"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!res.headers().contains_key("content-encoding"));

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn dynamic_compression_streaming_and_skip_gates() {
    let (address, backend) = spawn_compression_backend().await;
    let proxy = common::Running::new(compression_config(address)).await;
    let client = reqwest::Client::new();
    let payload = compression_payload();
    let expected_stream = format!(
        "{}{}{}",
        "chunk-one-".repeat(80),
        "chunk-two-".repeat(80),
        "chunk-three-".repeat(80)
    );

    for encoding in ["gzip", "br", "zstd"] {
        let res = client
            .get(proxy.url("/stream"))
            .header("accept-encoding", encoding)
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()["content-encoding"], encoding, "{encoding}");
        assert_eq!(
            decompress(encoding, &res.bytes().await.unwrap()),
            expected_stream.as_bytes(),
            "{encoding}"
        );
    }

    for (path, expected_status) in [
        ("/sse", StatusCode::OK),
        ("/image", StatusCode::OK),
        ("/grpc", StatusCode::OK),
        ("/no-transform", StatusCode::OK),
        ("/small", StatusCode::OK),
        ("/nocontent", StatusCode::NO_CONTENT),
        ("/notmodified", StatusCode::NOT_MODIFIED),
    ] {
        let res = client
            .get(proxy.url(path))
            .header("accept-encoding", "gzip, br, zstd")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), expected_status, "{path}");
        assert!(
            !res.headers().contains_key("content-encoding"),
            "{path}: {:?}",
            res.headers()
        );
        let body = res.bytes().await.unwrap();
        if expected_status == StatusCode::OK {
            let expected: &[u8] = if path == "/small" {
                b"tiny"
            } else {
                payload.as_bytes()
            };
            assert_eq!(body.as_ref(), expected, "{path}");
        }
    }

    // Upstream already-compressed: passes through verbatim.
    let res = client
        .get(proxy.url("/already"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(res.bytes().await.unwrap().as_ref(), payload.as_bytes());

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn file_server_dynamic_compression_precompressed_and_range_gates() {
    let root = tempfile::tempdir().unwrap();
    let payload = "file-server-dynamic-compression-payload/".repeat(120);
    std::fs::write(root.path().join("data.txt"), &payload).unwrap();
    std::fs::write(root.path().join("data.txt.zst"), b"ZST-BYTES").unwrap();

    let mut config = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            precompressed: true,
            ..FileServerConfig::default()
        },
    );
    config.routes.get_mut("app").unwrap().compression = Some(CompressionConfig::default());

    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    // Plain file response is dynamically compressed.
    let res = client
        .get(proxy.url("/data.txt"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert!(!res.headers().contains_key("content-length"));
    assert_eq!(
        decompress("gzip", &res.bytes().await.unwrap()),
        payload.as_bytes()
    );

    // Precompressed sidecar wins and is never double-compressed.
    let res = client
        .get(proxy.url("/data.txt"))
        .header("accept-encoding", "zstd")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "zstd");
    assert_eq!(res.bytes().await.unwrap().as_ref(), b"ZST-BYTES");

    // Range responses (206) are never compressed.
    let res = client
        .get(proxy.url("/data.txt"))
        .header("accept-encoding", "gzip")
        .header("range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!res.headers().contains_key("content-encoding"));
    assert_eq!(
        res.bytes().await.unwrap().as_ref(),
        payload.as_bytes()[..10].to_vec().as_slice()
    );

    // HEAD is never compressed.
    let res = client
        .head(proxy.url("/data.txt"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!res.headers().contains_key("content-encoding"));

    proxy.shutdown().await;
}

#[tokio::test]
async fn small_respond_and_redirect_bypass_compression_via_size_hint() {
    let mut config = compression_config("127.0.0.1:1".parse().unwrap());
    config.services.clear();
    config.routes.insert(
        "app".into(),
        HttpRouteConfig {
            paths: vec!["/health".into()],
            compression: Some(CompressionConfig::default()),
            respond: Some(StaticResponseConfig {
                status: 200,
                content_type: Some("text/plain".into()),
                body: "tiny".into(),
                headers: BTreeMap::new(),
            }),
            ..HttpRouteConfig::default()
        },
    );
    config.routes.insert(
        "old".into(),
        HttpRouteConfig {
            paths: vec!["/old".into()],
            compression: Some(CompressionConfig::default()),
            redirect: Some(StaticRedirectConfig {
                to: "/health".into(),
                status: 308,
            }),
            ..HttpRouteConfig::default()
        },
    );
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Small edge-local `respond` body (< min_bytes via size_hint) must not
    // be compressed even though `apply` sees no Content-Length header.
    let res = client
        .get(proxy.url("/health"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        !res.headers().contains_key("content-encoding"),
        "{:?}",
        res.headers()
    );
    assert_eq!(res.text().await.unwrap(), "tiny");

    // Empty 308 `redirect` body must not expand into a compressed frame.
    let res = client
        .get(proxy.url("/old"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 308);
    assert_eq!(res.headers()["location"], "/health");
    assert!(
        !res.headers().contains_key("content-encoding"),
        "{:?}",
        res.headers()
    );
    assert_eq!(res.bytes().await.unwrap().len(), 0);
    proxy.shutdown().await;
}

/// Recording shadow backend: captures (headers, body) after an optional
/// delay, increments `entered` on handler entry, and replies `status`.
async fn shadow_backend(
    status: StatusCode,
    delay: Duration,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<std::sync::Mutex<Vec<(BTreeMap<String, String>, String)>>>,
    Arc<AtomicUsize>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let entered = Arc::new(AtomicUsize::new(0));
    let rec = recorded.clone();
    let ent = entered.clone();
    let backend = tokio::spawn(async move {
        let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let rec = rec.clone();
            let ent = ent.clone();
            async move {
                ent.fetch_add(1, Ordering::Relaxed);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let headers: BTreeMap<_, _> = request
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                    .collect();
                let body = axum::body::to_bytes(request.into_body(), 10_000_000)
                    .await
                    .unwrap_or_default();
                rec.lock()
                    .unwrap()
                    .push((headers, String::from_utf8_lossy(&body).into_owned()));
                (status, "shadow")
            }
        });
        axum::serve(listener, app).await.unwrap();
    });
    (address, backend, recorded, entered)
}

async fn wait_until(mut check: impl FnMut() -> bool, what: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn mirror_config(service: &str, slot: Option<&str>) -> TrafficMirrorConfig {
    TrafficMirrorConfig {
        service: service.to_owned(),
        slot: slot.map(str::to_owned),
        ..TrafficMirrorConfig::default()
    }
}

#[tokio::test]
async fn mirror_to_weight_zero_slot_strips_headers_and_never_mutates_counters() {
    let (primary_addr, primary) = common::backend().await;
    let (shadow_addr, shadow, recorded, _entered) =
        shadow_backend(StatusCode::INTERNAL_SERVER_ERROR, Duration::ZERO).await;
    let mut config = common::config(primary_addr);
    let service = config.services.get_mut("app").unwrap();
    service.upstreams.clear();
    service.circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 1,
        break_duration: Duration::from_secs(60).into(),
    });
    service.passive_health = Some(PassiveHealthConfig {
        consecutive_failures: 1,
        eject_duration: Duration::from_secs(60).into(),
    });
    service.slots = BTreeMap::from([
        (
            "blue".into(),
            SlotConfig {
                weight: 100,
                upstreams: vec![UpstreamConfig {
                    address: primary_addr.to_string(),
                    ..UpstreamConfig::default()
                }],
            },
        ),
        (
            "green".into(),
            SlotConfig {
                weight: 0,
                upstreams: vec![UpstreamConfig {
                    address: shadow_addr.to_string(),
                    ..UpstreamConfig::default()
                }],
            },
        ),
    ]);
    let route = config.routes.get_mut("app").unwrap();
    let mut mirror = mirror_config("app", Some("green"));
    mirror.strip_headers = vec!["Authorization".into(), "Cookie".into()];
    route.mirror = Some(mirror);
    let proxy = common::Running::new(config).await;
    proxy.engine.outcomes.register_window("app", "blue", 1);
    proxy.engine.outcomes.register_window("app", "green", 1);

    let client = reqwest::Client::new();
    let response = client
        .post(proxy.url("/"))
        .header("authorization", "Bearer secret-token")
        .header("cookie", "session=secret")
        .header("x-keep", "yes")
        .body("hello-shadow")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let primary_body = response.text().await.unwrap();
    assert!(primary_body.contains("hello-shadow"), "{primary_body}");

    wait_until(
        || !recorded.lock().unwrap().is_empty(),
        "shadow request to green slot",
    )
    .await;
    let (headers, body) = recorded.lock().unwrap()[0].clone();
    assert_eq!(
        headers.get("x-vaelway-mirrored").map(String::as_str),
        Some("true")
    );
    assert!(!headers.contains_key("authorization"), "{headers:?}");
    assert!(!headers.contains_key("cookie"), "{headers:?}");
    assert_eq!(headers.get("x-keep").map(String::as_str), Some("yes"));
    assert_eq!(body, "hello-shadow");

    // Let the shadow 500 path settle, then prove neither the deploy
    // counters nor breaker/passive-health state were mutated by mirroring.
    wait_until(
        || {
            proxy
                .engine
                .outcomes
                .snapshot_counts("app", "blue", 1)
                .is_some_and(|c| c.total_requests >= 1)
        },
        "primary blue outcome recorded",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let green = proxy
        .engine
        .outcomes
        .snapshot_counts("app", "green", 1)
        .expect("green window registered");
    assert_eq!(green.total_requests, 0, "{green:?}");
    assert_eq!(green.error_5xx, 0, "{green:?}");
    assert_eq!(green.consecutive_failures, 0, "{green:?}");
    for slot in &proxy.engine.health.reports()[0].slots {
        for upstream in &slot.upstreams {
            assert_eq!(upstream.consecutive_failures, 0, "{slot:?}");
            assert_eq!(upstream.circuit_state, "closed", "{slot:?}");
        }
    }
    proxy.shutdown().await;
    primary.abort();
    shadow.abort();
}

#[tokio::test]
async fn mirror_slow_shadow_adds_no_primary_latency() {
    let (primary_addr, primary) = common::backend().await;
    let (shadow_addr, shadow, _recorded, entered) =
        shadow_backend(StatusCode::OK, Duration::from_secs(3)).await;
    let mut config = common::config(primary_addr);
    config.services.insert(
        "shadow".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow_addr.to_string(),
                ..UpstreamConfig::default()
            }],
            ..vaelway_core::config::ServiceConfig::default()
        },
    );
    let mut mirror = mirror_config("shadow", None);
    mirror.timeout = Duration::from_millis(500).into();
    config.routes.get_mut("app").unwrap().mirror = Some(mirror);
    let proxy = common::Running::new(config).await;

    let client = reqwest::Client::new();
    let started = std::time::Instant::now();
    let response = client.get(proxy.url("/")).send().await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();
    assert!(
        elapsed < Duration::from_millis(250),
        "primary took {elapsed:?}"
    );

    // The shadow was attempted (and timed out in the background) without
    // delaying the primary response above.
    wait_until(|| entered.load(Ordering::Relaxed) >= 1, "shadow entered").await;
    proxy.shutdown().await;
    primary.abort();
    shadow.abort();
}

#[tokio::test]
async fn mirror_max_in_flight_drops_excess_without_hanging_primary() {
    let (primary_addr, primary) = common::backend().await;
    let (shadow_addr, shadow, _recorded, entered) =
        shadow_backend(StatusCode::OK, Duration::from_millis(800)).await;
    let mut config = common::config(primary_addr);
    config.services.insert(
        "shadow".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow_addr.to_string(),
                ..UpstreamConfig::default()
            }],
            ..vaelway_core::config::ServiceConfig::default()
        },
    );
    let mut mirror = mirror_config("shadow", None);
    mirror.max_in_flight = 1;
    mirror.timeout = Duration::from_secs(5).into();
    config.routes.get_mut("app").unwrap().mirror = Some(mirror);
    let proxy = common::Running::new(config).await;

    let client = reqwest::Client::new();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        200
    );
    wait_until(
        || entered.load(Ordering::Relaxed) >= 1,
        "first shadow entered",
    )
    .await;
    // Permit is held by the slow shadow; excess primaries still succeed.
    for _ in 0..3 {
        assert_eq!(
            client.get(proxy.url("/")).send().await.unwrap().status(),
            200
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(entered.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
    primary.abort();
    shadow.abort();
}

#[tokio::test]
async fn mirror_oversized_and_percentage_and_buffered_paths() {
    let (primary_addr, primary) = common::backend().await;
    let (shadow_addr, shadow, recorded, _entered) =
        shadow_backend(StatusCode::OK, Duration::ZERO).await;
    let mut config = common::config(primary_addr);
    config.services.insert(
        "shadow".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow_addr.to_string(),
                ..UpstreamConfig::default()
            }],
            ..vaelway_core::config::ServiceConfig::default()
        },
    );
    let mut mirror = mirror_config("shadow", None);
    mirror.max_body_bytes = 4.into();
    config.routes.get_mut("app").unwrap().mirror = Some(mirror.clone());
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();

    // Oversized streaming body: primary succeeds, shadow copy dropped whole.
    let response = client
        .post(proxy.url("/"))
        .body("12345678")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.text().await.unwrap().contains("12345678"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(recorded.lock().unwrap().is_empty());

    // Small streaming body at 100% is mirrored intact.
    let response = client
        .post(proxy.url("/"))
        .body("abc")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();
    wait_until(|| !recorded.lock().unwrap().is_empty(), "small shadow body").await;
    assert_eq!(recorded.lock().unwrap()[0].1, "abc");

    // percentage = 0 sends nothing.
    config
        .routes
        .get_mut("app")
        .unwrap()
        .mirror
        .as_mut()
        .unwrap()
        .percentage = 0.0;
    proxy
        .engine
        .apply_snapshot(common::snapshot(config.clone(), 2))
        .unwrap();
    let response = client
        .post(proxy.url("/"))
        .body("abc")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(recorded.lock().unwrap().len(), 1);

    // Buffered (retryable PUT) body at 100% is mirrored intact.
    let route = config.routes.get_mut("app").unwrap();
    route.mirror.as_mut().unwrap().percentage = 100.0;
    route.mirror.as_mut().unwrap().max_body_bytes = 64.into();
    route.retry = Some(RetryConfig::default());
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 3))
        .unwrap();
    let response = client
        .put(proxy.url("/"))
        .body("buffered-body")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.text().await.unwrap();
    wait_until(
        || recorded.lock().unwrap().len() >= 2,
        "buffered shadow body",
    )
    .await;
    assert_eq!(recorded.lock().unwrap()[1].1, "buffered-body");

    proxy.shutdown().await;
    primary.abort();
    shadow.abort();
}

#[tokio::test]
async fn mirror_stalled_body_times_out_within_deadline_and_releases_permit() {
    // Raw shadow backend: first request gets 200 headers immediately, then
    // the body stalls for 3s. Later requests complete at once.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shadow_addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let shadow = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_clone.clone();
            tokio::spawn(async move {
                // Read request head (GET: no body).
                let mut buf = Vec::new();
                let mut chunk = [0_u8; 1024];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let idx = hits.fetch_add(1, Ordering::Relaxed);
                if idx == 0 {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let _ = stream.write_all(b"late").await;
                } else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nshadow",
                        )
                        .await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let (primary_addr, primary) = common::backend().await;
    let mut config = common::config(primary_addr);
    config.services.insert(
        "shadow".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: shadow_addr.to_string(),
                ..UpstreamConfig::default()
            }],
            ..vaelway_core::config::ServiceConfig::default()
        },
    );
    let mut mirror = mirror_config("shadow", None);
    mirror.timeout = Duration::from_millis(250).into();
    mirror.max_in_flight = 1;
    config.routes.get_mut("app").unwrap().mirror = Some(mirror);
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        200
    );
    wait_until(
        || hits.load(Ordering::Relaxed) >= 1,
        "stalled shadow request to arrive",
    )
    .await;

    // The single-flight deadline is 250ms from the shadow send; by ~450ms
    // after it arrived the permit must be released (not at the 3s stall
    // end), so this second primary IS mirrored.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        200
    );
    wait_until(
        || hits.load(Ordering::Relaxed) >= 2,
        "second shadow request after permit release",
    )
    .await;

    proxy.shutdown().await;
    primary.abort();
    shadow.abort();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "mock IdP plus full proxy OIDC scenarios"
)]
async fn oidc_pkce_flow_and_failure_paths() {
    use axum::Router;
    use axum::response::IntoResponse as _;
    use axum::routing::{get, post};
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::sync::Mutex as StdMutex;
    use vaelway_core::config::{OidcConfig, OidcUnauthAction};
    use vaelway_tls::oidc::pkce_challenge_s256;

    #[derive(Clone, PartialEq)]
    enum Mode {
        Good,
        WrongNonce,
        WrongGroups,
    }

    struct MockState {
        challenge: StdMutex<Option<String>>,
        nonce: StdMutex<Option<String>>,
        mode: StdMutex<Mode>,
        key: SigningKey,
        issuer: String,
    }

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    async fn start_mock() -> (
        std::net::SocketAddr,
        Arc<MockState>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let key = SigningKey::from_bytes(&[9_u8; 32]);
        let state = Arc::new(MockState {
            challenge: StdMutex::new(None),
            nonce: StdMutex::new(None),
            mode: StdMutex::new(Mode::Good),
            key,
            issuer: issuer.clone(),
        });
        let pubkey = state.key.verifying_key().to_bytes();
        let jwk = serde_json::json!({"kty":"OKP","crv":"Ed25519","kid":"test-key","alg":"EdDSA","use":"sig","x": b64(&pubkey)});
        let app = Router::new()
            .route("/.well-known/openid-configuration", get({
                let issuer = issuer.clone();
                move || {
                    let issuer = issuer.clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/authorize"),
                            "token_endpoint": format!("{issuer}/token"),
                            "jwks_uri": format!("{issuer}/jwks.json"),
                        }))
                    }
                }
            }))
            .route("/jwks.json", get({
                let jwk = jwk.clone();
                move || async move { axum::Json(serde_json::json!({"keys":[jwk]})) }
            }))
            .route("/authorize", get({
                let st = state.clone();
                move |axum::extract::Query(q): axum::extract::Query<BTreeMap<String, String>>| async move {
                    *st.challenge.lock().unwrap() = q.get("code_challenge").cloned();
                    *st.nonce.lock().unwrap() = q.get("nonce").cloned();
                    axum::Json(serde_json::json!({"code":"test-code","state": q.get("state").cloned().unwrap_or_default()}))
                }
            }))
            .route("/token", post({
                let st = state.clone();
                move |axum::extract::Form(form): axum::extract::Form<BTreeMap<String, String>>| async move {
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    let expected = st.challenge.lock().unwrap().clone().unwrap_or_default();
                    if pkce_challenge_s256(&verifier) != expected {
                        return (StatusCode::BAD_REQUEST, "pkce mismatch").into_response();
                    }
                    let mode = st.mode.lock().unwrap().clone();
                    let nonce = if mode == Mode::WrongNonce {
                        "wrong-nonce".to_owned()
                    } else {
                        st.nonce.lock().unwrap().clone().unwrap_or_default()
                    };
                    let groups = if mode == Mode::WrongGroups { vec!["users"] } else { vec!["admins"] };
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs().cast_signed();
                    let header = b64(serde_json::json!({"alg":"EdDSA","typ":"JWT","kid":"test-key"}).to_string().as_bytes());
                    let payload = b64(serde_json::json!({
                        "iss": st.issuer, "aud":"test-client", "sub":"user-123",
                        "email":"user@example.com", "groups": groups, "nonce": nonce,
                        "exp": now + 3600, "iat": now,
                    }).to_string().as_bytes());
                    let signing_input = format!("{header}.{payload}");
                    let sig = b64(&st.key.sign(signing_input.as_bytes()).to_bytes());
                    axum::Json(serde_json::json!({"access_token":"unused","id_token": format!("{signing_input}.{sig}")}))
                        .into_response()
                }
            }));
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, state, handle)
    }

    fn oidc_config(
        issuer: &str,
        required_groups: Vec<String>,
        action: OidcUnauthAction,
    ) -> OidcConfig {
        let mut map = BTreeMap::new();
        map.insert("email".to_owned(), "X-User-Email".to_owned());
        map.insert("sub".to_owned(), "X-User-Id".to_owned());
        OidcConfig {
            issuer: issuer.to_owned(),
            client_id: "test-client".to_owned(),
            client_secret: Some(vaelway_core::types::SecretString::new("test-secret")),
            redirect_url: "http://127.0.0.1:1/__vaelway/oidc/callback".to_owned(),
            cookie_secret: vaelway_core::types::SecretString::new(
                "0123456789abcdef0123456789abcdef",
            ),
            forward_claims_headers: map,
            required_groups,
            unauthenticated_action: action,
            allow_insecure_http: true,
            allow_private_ips: true,
            ..OidcConfig::default()
        }
    }

    fn extract_cookie(headers: &reqwest::header::HeaderMap, name: &str) -> String {
        for value in headers.get_all("set-cookie") {
            let text = value.to_str().unwrap_or_default();
            if let Some(pair) = text.split(';').next()
                && pair.trim().starts_with(&format!("{name}="))
            {
                return pair.trim().to_owned();
            }
        }
        panic!("cookie {name} not set in {headers:?}");
    }

    common::ring();
    let (mock_addr, mock_state, mock_handle) = start_mock().await;
    let issuer = format!("http://{mock_addr}");
    let (backend_addr, backend) = common::backend().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Happy path.
    {
        *mock_state.mode.lock().unwrap() = Mode::Good;
        let mut cfg = common::config(backend_addr);
        cfg.routes.get_mut("app").unwrap().oidc = Some(oidc_config(
            &issuer,
            vec!["admins".into()],
            OidcUnauthAction::Redirect,
        ));
        let proxy = common::Running::new(cfg).await;
        let resp = client
            .get(proxy.url("/protected?x=1"))
            .header("accept", "text/html")
            .header("x-user-email", "spoofed@example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 302, "login redirect expected");
        let location = resp.headers()["location"]
            .to_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            location.starts_with(&format!("{issuer}/authorize")),
            "{location}"
        );
        assert!(
            location.contains("code_challenge_method=S256"),
            "{location}"
        );
        let tx_cookie = extract_cookie(resp.headers(), "vaelway_oidc_tx");
        // IdP authorize step (mock stores challenge/nonce, returns code/state).
        let auth_resp = client.get(&location).send().await.unwrap();
        assert_eq!(auth_resp.status(), 200);
        let auth_json: serde_json::Value = auth_resp.json().await.unwrap();
        let state = auth_json["state"].as_str().unwrap().to_owned();
        // Wrong state -> 401.
        let bad = client
            .get(proxy.url("/__vaelway/oidc/callback?code=test-code&state=wrong"))
            .header("cookie", &tx_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), 401);
        // Correct callback -> 302 to sanitized return_to with session cookie.
        let cb = client
            .get(proxy.url(&format!(
                "/__vaelway/oidc/callback?code=test-code&state={state}"
            )))
            .header("cookie", &tx_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(cb.status(), 302, "callback failed");
        assert_eq!(
            cb.headers()["location"].to_str().unwrap_or_default(),
            "/protected?x=1"
        );
        let session_cookie = extract_cookie(cb.headers(), "vaelway_oidc");
        // Authenticated request forwards claims and strips spoofed header.
        let ok = client
            .get(proxy.url("/protected"))
            .header("accept", "application/json")
            .header("cookie", &session_cookie)
            .header("x-user-email", "spoofed@example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let body = ok.text().await.unwrap();
        assert!(body.contains("user@example.com"), "{body}");
        assert!(body.contains("user-123"), "{body}");
        assert!(!body.contains("spoofed@example.com"), "{body}");
        // Tampered session cookie -> 401 (JSON accept).
        let tampered = format!("{session_cookie}x");
        let denied = client
            .get(proxy.url("/protected"))
            .header("accept", "application/json")
            .header("cookie", &tampered)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 401);
        proxy.shutdown().await;
    }

    // MED-04: route OIDC Set-Cookie Secure behind trusted TLS proxy / https redirect.
    {
        *mock_state.mode.lock().unwrap() = Mode::Good;
        let set_cookie_secure = |cfg, fwd_proto: bool| {
            let client = client.clone();
            async move {
                let proxy = common::Running::new(cfg).await;
                let mut req = client
                    .get(proxy.url("/protected"))
                    .header("accept", "text/html");
                if fwd_proto {
                    req = req.header("x-forwarded-proto", "https");
                }
                let resp = req.send().await.unwrap();
                assert_eq!(resp.status(), 302);
                let secure = resp
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .any(|v| v.to_str().unwrap_or_default().contains("; Secure"));
                proxy.shutdown().await;
                secure
            }
        };
        // Untrusted peer + X-Forwarded-Proto https + http redirect -> no Secure.
        let mut cfg = common::config(backend_addr);
        cfg.routes.get_mut("app").unwrap().oidc =
            Some(oidc_config(&issuer, vec![], OidcUnauthAction::Redirect));
        assert!(!set_cookie_secure(cfg, true).await);
        // Trusted proxy peer + X-Forwarded-Proto https -> Secure.
        let mut cfg = common::config(backend_addr);
        cfg.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
        cfg.routes.get_mut("app").unwrap().oidc =
            Some(oidc_config(&issuer, vec![], OidcUnauthAction::Redirect));
        assert!(set_cookie_secure(cfg, true).await);
        // https redirect_url alone -> Secure even untrusted without fwd proto.
        let mut cfg = common::config(backend_addr);
        let mut oc = oidc_config(&issuer, vec![], OidcUnauthAction::Redirect);
        oc.redirect_url = "https://127.0.0.1:1/__vaelway/oidc/callback".to_owned();
        cfg.routes.get_mut("app").unwrap().oidc = Some(oc);
        assert!(set_cookie_secure(cfg, false).await);
    }

    // Wrong nonce -> 401 at callback.
    {
        *mock_state.mode.lock().unwrap() = Mode::WrongNonce;
        let mut cfg = common::config(backend_addr);
        cfg.routes.get_mut("app").unwrap().oidc =
            Some(oidc_config(&issuer, vec![], OidcUnauthAction::Redirect));
        let proxy = common::Running::new(cfg).await;
        let resp = client
            .get(proxy.url("/protected"))
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        let location = resp.headers()["location"]
            .to_str()
            .unwrap_or_default()
            .to_owned();
        let tx_cookie = extract_cookie(resp.headers(), "vaelway_oidc_tx");
        let auth_json: serde_json::Value = client
            .get(&location)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let state = auth_json["state"].as_str().unwrap();
        let cb = client
            .get(proxy.url(&format!(
                "/__vaelway/oidc/callback?code=test-code&state={state}"
            )))
            .header("cookie", &tx_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(cb.status(), 401);
        proxy.shutdown().await;
    }

    // Missing required group -> 403 at callback.
    {
        *mock_state.mode.lock().unwrap() = Mode::WrongGroups;
        let mut cfg = common::config(backend_addr);
        cfg.routes.get_mut("app").unwrap().oidc = Some(oidc_config(
            &issuer,
            vec!["admins".into()],
            OidcUnauthAction::Redirect,
        ));
        let proxy = common::Running::new(cfg).await;
        let resp = client
            .get(proxy.url("/protected"))
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        let location = resp.headers()["location"]
            .to_str()
            .unwrap_or_default()
            .to_owned();
        let tx_cookie = extract_cookie(resp.headers(), "vaelway_oidc_tx");
        let auth_json: serde_json::Value = client
            .get(&location)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let state = auth_json["state"].as_str().unwrap();
        let cb = client
            .get(proxy.url(&format!(
                "/__vaelway/oidc/callback?code=test-code&state={state}"
            )))
            .header("cookie", &tx_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(cb.status(), 403);
        proxy.shutdown().await;
    }

    // unauthorized401 action -> 401 instead of redirect.
    {
        *mock_state.mode.lock().unwrap() = Mode::Good;
        let mut cfg = common::config(backend_addr);
        cfg.routes.get_mut("app").unwrap().oidc = Some(oidc_config(
            &issuer,
            vec![],
            OidcUnauthAction::Unauthorized401,
        ));
        let proxy = common::Running::new(cfg).await;
        let resp = client
            .get(proxy.url("/protected"))
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
        proxy.shutdown().await;
    }

    backend.abort();
    mock_handle.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one combined cross-feature scenario")]
async fn file_server_compression_cors_jwt_combined_preflight_304_and_weak_etag() {
    let root = tempfile::tempdir().unwrap();
    let payload = "{\"k\":\"vaelway-bench\",\"v\":123456},".repeat(64);
    std::fs::write(root.path().join("asset.json"), &payload).unwrap();
    let (jwks, token) = signed_token();
    let mut config = file_server_config(
        vec!["/{*rest}".into()],
        None,
        FileServerConfig {
            root: root.path().to_path_buf(),
            etag: true,
            ..FileServerConfig::default()
        },
    );
    let route = config.routes.get_mut("app").unwrap();
    route.compression = Some(CompressionConfig {
        min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1),
        ..CompressionConfig::default()
    });
    route.cors = Some(CorsConfig {
        enabled: true,
        allow_origins: vec!["https://app.example.com".into()],
        allow_methods: vec!["GET".into(), "OPTIONS".into()],
        allow_headers: vec!["Authorization".into()],
        ..CorsConfig::default()
    });
    route.jwt_auth = Some(JwtAuthConfig {
        jwks_json: Some(jwks),
        issuer: Some("issuer".into()),
        audience: Some("api".into()),
        required_scopes: vec!["read".into()],
        ..JwtAuthConfig::default()
    });
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();

    // CORS preflight bypasses JWT and file-server method guard: 204.
    let pre = client
        .request(reqwest::Method::OPTIONS, proxy.url("/asset.json"))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "GET")
        .header("access-control-request-headers", "authorization")
        .send()
        .await
        .unwrap();
    assert_eq!(pre.status(), 204, "preflight status {}", pre.status());
    assert_eq!(
        pre.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );

    // Unauthenticated GET is still 401.
    assert_eq!(
        client
            .get(proxy.url("/asset.json"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let res = client
        .get(proxy.url("/asset.json"))
        .bearer_auth(&token)
        .header("origin", "https://app.example.com")
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(
        res.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    let vary = res.headers()["vary"].to_str().unwrap().to_owned();
    assert!(
        vary.contains("Accept-Encoding") && vary.contains("Origin"),
        "vary={vary}"
    );
    let etag = res.headers()["etag"].to_str().unwrap().to_owned();
    assert!(etag.starts_with("W/"), "weak etag expected: {etag}");
    assert_eq!(
        decompress("gzip", &res.bytes().await.unwrap()),
        payload.as_bytes()
    );

    // Weak-tag revalidation: 304 keeps Vary + ACAO, uncompressed.
    let not_mod = client
        .get(proxy.url("/asset.json"))
        .bearer_auth(&token)
        .header("origin", "https://app.example.com")
        .header("accept-encoding", "gzip")
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod.status(), 304);
    assert!(!not_mod.headers().contains_key("content-encoding"));
    assert_eq!(
        not_mod.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    let vary2 = not_mod.headers()["vary"].to_str().unwrap().to_owned();
    assert!(
        vary2.contains("Accept-Encoding") && vary2.contains("Origin"),
        "vary2={vary2}"
    );

    proxy.shutdown().await;
}
