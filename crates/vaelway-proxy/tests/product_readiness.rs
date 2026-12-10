//! Product protocol contracts: real listeners, HTTP/2, streaming, authentication, pooling.
mod common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{Router, body::Body, extract::Request, response::IntoResponse};
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use vaelway_core::config::{
    ForwardAuthConfig, ForwardAuthOnError, HealthCheckConfig, HttpRouteConfig, ListenerProtocol,
    PathRewriteConfig, StaticRedirectConfig, StaticResponseConfig,
};
use vaelway_core::traits::ProxyStatusProvider;

async fn backend(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (address, task)
}

#[tokio::test]
async fn h2c_and_alpn_h2_emit_host_and_origin_form() {
    let app = Router::new().fallback(|req: Request| async move {
        assert!(
            req.uri().scheme().is_none(),
            "origin form required: {}",
            req.uri()
        );
        assert!(
            req.headers()["host"]
                .to_str()
                .unwrap()
                .starts_with("vault.example.com:")
        );
        assert_eq!(req.uri().path_and_query().unwrap(), "/path?q=1");
        "ok"
    });
    let (address, task) = backend(app).await;
    for tls in [false, true] {
        let mut config = common::config(address);
        if tls {
            let listener = config.listeners.get_mut("test").unwrap();
            listener.tls = true;
            listener.h2c = false;
            listener.protocol = ListenerProtocol::Https;
        }
        let proxy = common::Running::new(config).await;
        let stream = TcpStream::connect(proxy.address).await.unwrap();
        if tls {
            let client = reqwest::Client::builder()
                .no_proxy()
                .resolve("vault.example.com", proxy.address)
                .danger_accept_invalid_certs(true)
                .build()
                .unwrap();
            let res = client
                .get(format!(
                    "https://vault.example.com:{}/path?q=1",
                    proxy.address.port()
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(res.version(), reqwest::Version::HTTP_2);
            assert_eq!(res.text().await.unwrap(), "ok");
        } else {
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap();
            let connection = tokio::spawn(connection);
            let request = http::Request::builder()
                .uri("http://vault.example.com:8443/path?q=1")
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(sender.send_request(request).await.unwrap().status(), 200);
            connection.abort();
        }
        proxy.shutdown().await;
    }
    task.abort();
}

#[tokio::test]
async fn health_host_method_and_headers_keep_allowlisted_backend_healthy() {
    let probes = Arc::new(AtomicUsize::new(0));
    let seen = probes.clone();
    let app = Router::new().fallback(move |req: Request| {
        let seen = seen.clone();
        async move {
            if req
                .headers()
                .get("host")
                .is_some_and(|v| v == "vault.example.com")
                && req.method() == "HEAD"
                && req.headers().get("x-probe").is_some_and(|v| v == "yes")
            {
                seen.fetch_add(1, Ordering::Relaxed);
                StatusCode::OK
            } else {
                StatusCode::MISDIRECTED_REQUEST
            }
        }
    });
    let (address, task) = backend(app).await;
    let mut config = common::config(address);
    config.services.get_mut("app").unwrap().health_check = Some(HealthCheckConfig {
        host: Some("vault.example.com".into()),
        method: "HEAD".into(),
        headers: [("x-probe".into(), "yes".into())].into(),
        interval: Duration::from_millis(10).into(),
        healthy_threshold: 1,
        unhealthy_threshold: 1,
        ..Default::default()
    });
    let proxy = common::Running::new(config).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while probes.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(proxy.engine.upstream_health().await[0].slots[0].upstreams[0].healthy);
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn head_content_length_and_range_metadata_pass_through() {
    let app = Router::new().fallback(|req: Request| async move {
        if req.method() == "HEAD" {
            Response::builder()
                .header("content-length", "12345")
                .body(Body::empty())
                .unwrap()
        } else {
            assert_eq!(req.headers()["range"], "bytes=0-2");
            Response::builder()
                .status(206)
                .header("content-range", "bytes 0-2/12345")
                .header("etag", "\"artifact\"")
                .body(Body::from("abc"))
                .unwrap()
        }
    });
    let (address, task) = backend(app).await;
    let proxy = common::Running::new(common::config(address)).await;
    let client = reqwest::Client::new();
    let res = client.head(proxy.url("/")).send().await.unwrap();
    assert_eq!(res.headers()["content-length"], "12345");
    assert!(res.bytes().await.unwrap().is_empty());
    let res = client
        .get(proxy.url("/"))
        .header("range", "bytes=0-2")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 206);
    assert_eq!(res.headers()["content-range"], "bytes 0-2/12345");
    assert_eq!(res.headers()["etag"], "\"artifact\"");
    assert_eq!(res.text().await.unwrap(), "abc");
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn timeout_unavailable_and_transport_have_distinct_statuses() {
    let (address, task) = backend(Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        "slow"
    }))
    .await;
    let mut config = common::config(address);
    config.services.get_mut("app").unwrap().request_timeout = Duration::from_millis(20).into();
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        504
    );
    config.services.get_mut("app").unwrap().upstreams[0].max_conns = Some(0);
    proxy
        .engine
        .apply_snapshot(common::snapshot(config.clone(), 2))
        .unwrap();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        503
    );
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.services.get_mut("app").unwrap().upstreams[0].address =
        closed.local_addr().unwrap().to_string();
    config.services.get_mut("app").unwrap().upstreams[0].max_conns = None;
    drop(closed);
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 3))
        .unwrap();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        502
    );
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn unlimited_upload_and_expect_are_streamed_without_stall() {
    let app = Router::new().fallback(|req: Request| async move {
        assert!(!req.headers().contains_key("expect"));
        axum::body::to_bytes(req.into_body(), 20_000_000)
            .await
            .unwrap()
            .len()
            .to_string()
    });
    let (address, task) = backend(app).await;
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().max_body_bytes = Some(0.into());
    let proxy = common::Running::new(config).await;
    let body = reqwest::Body::wrap(http_body_util::StreamBody::new(futures_util::stream::iter(
        (0..12).map(|_| {
            Ok::<_, Infallible>(http_body::Frame::data(Bytes::from(vec![b'x'; 1_000_000])))
        }),
    )));
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        reqwest::Client::new()
            .post(proxy.url("/"))
            .header("expect", "100-continue")
            .body(body)
            .send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "12000000");
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn sse_is_incremental_and_outlives_request_timeout() {
    let app = Router::new().fallback(|| async {
        let chunks = futures_util::stream::unfold(0, |i| async move {
            if i == 3 {
                return None;
            }
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Some((
                Ok::<_, Infallible>(Bytes::from(format!("data: {i}\n\n"))),
                i + 1,
            ))
        });
        (
            [("content-type", "text/event-stream")],
            Body::from_stream(chunks),
        )
            .into_response()
    });
    let (address, task) = backend(app).await;
    let mut config = common::config(address);
    config.services.get_mut("app").unwrap().request_timeout = Duration::from_millis(50).into();
    let proxy = common::Running::new(config).await;
    let mut res = reqwest::Client::new()
        .get(proxy.url("/"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    let first = tokio::time::timeout(Duration::from_millis(70), res.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first, "data: 0\n\n");
    let rest = res.text().await.unwrap();
    assert!(rest.contains("data: 1") && rest.contains("data: 2"));
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn forwarded_port_prefix_and_service_host_overrides() {
    let (address, task) = common::backend().await;
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().rewrite = Some(PathRewriteConfig {
        strip_prefix: Some("/api".into()),
        ..Default::default()
    });
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::new();
    let res: serde_json::Value = client
        .get(proxy.url("/api/item"))
        .header("host", "example.com:8443")
        .header("connection", "x-forwarded-port, x-forwarded-prefix, host")
        .header("x-forwarded-port", "evil")
        .header("x-forwarded-prefix", "evil")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["headers"]["host"], "example.com:8443");
    assert_eq!(res["headers"]["x-forwarded-port"], "8443");
    assert_eq!(res["headers"]["x-forwarded-prefix"], "/api");
    config.services.get_mut("app").unwrap().preserve_host = false;
    proxy
        .engine
        .apply_snapshot(common::snapshot(config.clone(), 2))
        .unwrap();
    let res: serde_json::Value = client
        .get(proxy.url("/api/item"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["headers"]["host"], address.to_string());
    config.services.get_mut("app").unwrap().upstream_host = Some("backend.example.com".into());
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 3))
        .unwrap();
    let res: serde_json::Value = client
        .get(proxy.url("/api/item"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["headers"]["host"], "backend.example.com");
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn static_response_and_redirect_need_no_backend() {
    let mut config = common::config("127.0.0.1:1".parse().unwrap());
    config.services.clear();
    config.routes.insert(
        "app".into(),
        HttpRouteConfig {
            paths: vec!["/health".into()],
            respond: Some(StaticResponseConfig {
                content_type: Some("application/json".into()),
                body: "{\"ok\":true}".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    config.routes.insert(
        "redirect".into(),
        HttpRouteConfig {
            paths: vec!["/old".into()],
            redirect: Some(StaticRedirectConfig {
                to: "/health".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let res = client.get(proxy.url("/health")).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/json");
    assert_eq!(res.text().await.unwrap(), "{\"ok\":true}");
    let res = client.get(proxy.url("/old")).send().await.unwrap();
    assert_eq!(res.status(), 308);
    assert_eq!(res.headers()["location"], "/health");
    proxy.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "authentication scenarios share one live fixture"
)]
async fn forward_auth_copies_identity_blocks_denials_and_fails_closed() {
    let app = Router::new().fallback(|req: Request| async move {
        assert_eq!(req.method(), "GET");
        assert_eq!(req.headers()["cookie"], "session=yes");
        assert_eq!(req.headers()["x-forwarded-method"], "POST");
        assert_eq!(req.headers()["x-forwarded-uri"], "/resource?q=1");
        assert_eq!(req.headers()["x-original-uri"], "/resource?q=1");
        assert_eq!(req.headers()["x-forwarded-host"], "app.example.com");
        assert_eq!(req.headers()["x-forwarded-proto"], "http");
        assert_eq!(req.headers()["x-forwarded-for"], "127.0.0.1");
        assert!(!req.headers().contains_key("x-vaelspire-user-id"));
        match req.uri().path() {
            "/allow" => Response::builder()
                .header("x-vaelspire-user-id", "verified")
                .body(Body::empty())
                .unwrap(),
            "/login" => Response::builder()
                .status(302)
                .header("location", "/login")
                .header("set-cookie", "a=1")
                .header("set-cookie", "b=2")
                .body(Body::from("login"))
                .unwrap(),
            _ => Response::builder()
                .status(401)
                .header("www-authenticate", "Bearer")
                .body(Body::from("denied"))
                .unwrap(),
        }
    });
    let (auth_address, auth_task) = backend(app).await;
    let (address, task) = common::backend().await;
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().forward_auth = Some(ForwardAuthConfig {
        url: format!("http://{auth_address}/allow"),
        copy_headers: vec!["X-Vaelspire-User-Id".into()],
        ..Default::default()
    });
    let proxy = common::Running::new(config.clone()).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for (index, (path, expected)) in [("allow", 200), ("login", 302), ("deny", 401)]
        .into_iter()
        .enumerate()
    {
        config
            .routes
            .get_mut("app")
            .unwrap()
            .forward_auth
            .as_mut()
            .unwrap()
            .url = format!("http://{auth_address}/{path}");
        proxy
            .engine
            .apply_snapshot(common::snapshot(config.clone(), index as u64 + 2))
            .unwrap();
        let res = client
            .post(proxy.url("/resource?q=1"))
            .header("host", "app.example.com")
            .header("cookie", "session=yes")
            .header("x-vaelspire-user-id", "spoof")
            .header("connection", "x-vaelspire-user-id")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), expected);
        if expected == 200 {
            let value: serde_json::Value = res.json().await.unwrap();
            assert_eq!(value["headers"]["x-vaelspire-user-id"], "verified");
        } else if expected == 302 {
            assert_eq!(res.headers()["location"], "/login");
            assert_eq!(res.headers().get_all("set-cookie").iter().count(), 2);
            assert_eq!(res.text().await.unwrap(), "login");
        } else {
            assert_eq!(res.text().await.unwrap(), "denied");
        }
    }
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config
        .routes
        .get_mut("app")
        .unwrap()
        .forward_auth
        .as_mut()
        .unwrap()
        .url = format!("http://{}/auth", closed.local_addr().unwrap());
    drop(closed);
    proxy
        .engine
        .apply_snapshot(common::snapshot(config.clone(), 8))
        .unwrap();
    assert_eq!(
        client.get(proxy.url("/")).send().await.unwrap().status(),
        503
    );
    config
        .routes
        .get_mut("app")
        .unwrap()
        .forward_auth
        .as_mut()
        .unwrap()
        .on_error = ForwardAuthOnError::Allow;
    proxy
        .engine
        .apply_snapshot(common::snapshot(config, 9))
        .unwrap();
    let res: serde_json::Value = client
        .get(proxy.url("/"))
        .header("x-vaelspire-user-id", "spoof")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(res["headers"].get("x-vaelspire-user-id").is_none());
    proxy.shutdown().await;
    task.abort();
    auth_task.abort();
}

#[tokio::test]
async fn http1_backend_connections_are_reused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        hyper::service::service_fn(|_| async {
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }),
                    )
                    .await
                    .unwrap();
            });
        }
    });
    let proxy = common::Running::new(common::config(address)).await;
    let client = reqwest::Client::new();
    for _ in 0..5 {
        assert_eq!(
            client
                .get(proxy.url("/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
    }
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn https_http1_backend_connections_are_reused() {
    common::ring();
    let resolver = Arc::new(vaelway_tls::DynamicCertResolver::new_ring());
    let cert = vaelway_tls::DevCa::generate_self_signed(&["localhost".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&cert).unwrap();
    let tls = resolver
        .build_server_config_with_alpn(
            &vaelway_core::config::TlsConfig::default(),
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::Relaxed);
            let acceptor = tokio_rustls::TlsAcceptor::from(tls.clone());
            tokio::spawn(async move {
                let stream = acceptor.accept(stream).await.unwrap();
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        hyper::service::service_fn(
                            |request: http::Request<hyper::body::Incoming>| async move {
                                assert!(request.uri().scheme().is_none());
                                assert_eq!(request.headers()["host"], "vault.example.com");
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                    b"secure",
                                ))))
                            },
                        ),
                    )
                    .await
                    .unwrap();
            });
        }
    });
    let mut config = common::config(address);
    let service = config.services.get_mut("app").unwrap();
    service.protocol = vaelway_core::config::UpstreamProtocol::Https;
    service.tls_upstream.insecure_skip_verify = true;
    service.tls_upstream.server_name = Some("localhost".into());
    let proxy = common::Running::new(config).await;
    let client = reqwest::Client::new();
    for _ in 0..5 {
        assert_eq!(
            client
                .get(proxy.url("/"))
                .header("host", "vault.example.com")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "secure"
        );
    }
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
    task.abort();
}

#[tokio::test]
async fn websocket_uses_route_idle_override() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(
                    |mut request: http::Request<hyper::body::Incoming>| async move {
                        let upgrade = hyper::upgrade::on(&mut request);
                        tokio::spawn(async move {
                            let mut stream = TokioIo::new(upgrade.await.unwrap());
                            let _ = stream.read_u8().await;
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(101)
                                .header("connection", "upgrade")
                                .header("upgrade", "websocket")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    },
                ),
            )
            .with_upgrades()
            .await
            .unwrap();
    });
    let mut config = common::config(address);
    config.routes.get_mut("app").unwrap().timeouts =
        Some(vaelway_core::config::RouteTimeoutsConfig {
            idle: Some(Duration::from_millis(25).into()),
            ..Default::default()
        });
    let proxy = common::Running::new(config).await;
    let stream = TcpStream::connect(proxy.address).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let driver = tokio::spawn(connection.with_upgrades());
    let request = http::Request::builder()
        .uri("/")
        .header("host", "example.com")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut res = sender.send_request(request).await.unwrap();
    assert_eq!(res.status(), 101);
    let mut tunnel = TokioIo::new(hyper::upgrade::on(&mut res).await.unwrap());
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    driver.abort();
    proxy.shutdown().await;
    backend.abort();
}
