mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vaelway_core::config::{
    IpFilterConfig, IpListConfig, ListenerProtocol, ProxyProtocolInboundConfig,
    ProxyProtocolVersion, TcpServiceConfig, TcpTlsMode, UpstreamConfig, UpstreamTlsConfig,
    VaelwayConfig,
};
use vaelway_core::ip_lists::IpListSourceKind;
use vaelway_proxy::PrefixedStream;
use vaelway_proxy::proxy_protocol::{encode_outbound_header, read_inbound_header};
use vaelway_tls::{DevCa, DynamicCertResolver, build_upstream_tls_config};

fn config(address: SocketAddr, mode: TcpTlsMode) -> VaelwayConfig {
    let mut config = common::config(address);
    config.routes.clear();
    config.services.clear();
    let listener = config.listeners.get_mut("test").unwrap();
    listener.protocol = ListenerProtocol::Tcp;
    listener.h2c = false;
    config.tcp_services.insert(
        "db".into(),
        TcpServiceConfig {
            listener: "test".into(),
            mode,
            upstreams: vec![UpstreamConfig {
                address: address.to_string(),
                ..UpstreamConfig::default()
            }],
            ..TcpServiceConfig::default()
        },
    );
    config
}

async fn echo_backend(
    tls: bool,
    answer: &'static [u8],
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    common::ring();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let resolver = Arc::new(DynamicCertResolver::new_ring());
    let certificate =
        DevCa::generate_self_signed(&["a.db.local".into(), "b.db.local".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&certificate).unwrap();
    let acceptor = TlsAcceptor::from(
        resolver
            .build_server_config_with_alpn(&vaelway_core::config::TlsConfig::default(), vec![])
            .unwrap(),
    );
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if tls {
                    let mut stream = acceptor.accept(stream).await.unwrap();
                    exchange_backend(&mut stream, answer).await;
                } else {
                    exchange_backend(&mut { stream }, answer).await;
                }
            });
        }
    });
    (address, task)
}

async fn exchange_backend<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, answer: &[u8]) {
    let mut ping = [0; 4];
    stream.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"PING");
    stream.write_all(answer).await.unwrap();
}

async fn tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
) -> tokio_rustls::client::TlsStream<S> {
    common::ring();
    let mut config = (*build_upstream_tls_config(&UpstreamTlsConfig {
        insecure_skip_verify: true,
        ..UpstreamTlsConfig::default()
    })
    .unwrap())
    .clone();
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), stream)
        .await
        .unwrap()
}

async fn ping<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, expected: &[u8]) {
    stream.write_all(b"PING").await.unwrap();
    let mut response = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, expected);
}

#[tokio::test]
async fn prefix_replay_is_lossless_and_writes_delegate() {
    let (a, mut b) = tokio::io::duplex(32);
    let mut a = PrefixedStream::new(b"prefix".to_vec(), a);
    b.write_all(b"suffix").await.unwrap();
    let mut output = [0; 12];
    a.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"prefixsuffix");
    a.write_all(b"back").await.unwrap();
    let mut output = [0; 4];
    b.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"back");
}

#[tokio::test]
async fn plain_tcp_round_trip() {
    let (address, backend) = echo_backend(false, b"+PONG\r\n").await;
    let proxy = common::Running::new(config(address, TcpTlsMode::Tcp)).await;
    ping(
        &mut TcpStream::connect(proxy.address).await.unwrap(),
        b"+PONG\r\n",
    )
    .await;
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn redis_and_raw_tls_terminate_to_plaintext() {
    for mode in [TcpTlsMode::Redis, TcpTlsMode::RawTls] {
        let (address, backend) = echo_backend(false, b"+PONG\r\n").await;
        let proxy = common::Running::new(config(address, mode)).await;
        let stream = TcpStream::connect(proxy.address).await.unwrap();
        let mut stream = tls(stream, "localhost").await;
        ping(&mut stream, b"+PONG\r\n").await;
        drop(stream);
        proxy.shutdown().await;
        backend.abort();
    }
}

#[tokio::test]
async fn sni_passthrough_routes_distinct_tls_backends() {
    let (a, backend_a) = echo_backend(true, b"AAAA").await;
    let (b, backend_b) = echo_backend(true, b"BBBB").await;
    let mut config = config(a, TcpTlsMode::SniPassthrough);
    config.tcp_services.get_mut("db").unwrap().sni = vec!["a.db.local".into()];
    let mut second = config.tcp_services["db"].clone();
    second.sni = vec!["b.db.local".into()];
    second.upstreams[0].address = b.to_string();
    config.tcp_services.insert("other".into(), second);
    let proxy = common::Running::new(config).await;
    for (host, expected) in [("a.db.local", b"AAAA"), ("b.db.local", b"BBBB")] {
        let stream = TcpStream::connect(proxy.address).await.unwrap();
        ping(&mut tls(stream, host).await, expected).await;
    }
    proxy.shutdown().await;
    backend_a.abort();
    backend_b.abort();
}

#[tokio::test]
async fn postgres_gss_sslrequest_and_pg17_direct_tls() {
    let (address, backend) = echo_backend(false, b"PONG").await;
    let proxy = common::Running::new(config(address, TcpTlsMode::Postgres)).await;
    let mut stream = TcpStream::connect(proxy.address).await.unwrap();
    stream
        .write_all(&[0, 0, 0, 8, 4, 210, 22, 48])
        .await
        .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'N');
    stream
        .write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
        .await
        .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'S');
    ping(&mut tls(stream, "localhost").await, b"PONG").await;
    let stream = TcpStream::connect(proxy.address).await.unwrap();
    let mut direct = tls(stream, "localhost").await;
    assert_eq!(
        direct.get_ref().1.alpn_protocol(),
        Some(b"postgresql".as_slice())
    );
    ping(&mut direct, b"PONG").await;
    drop(direct);
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn postgres_require_tls_error_response() {
    let (address, backend) = echo_backend(false, b"PONG").await;
    let proxy = common::Running::new(config(address, TcpTlsMode::Postgres)).await;
    let mut stream = TcpStream::connect(proxy.address).await.unwrap();
    stream.write_all(&[0, 0, 0, 8, 0, 3, 0, 0]).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'E');
    let length = stream.read_u32().await.unwrap();
    let mut fields = vec![0; usize::try_from(length - 4).unwrap()];
    stream.read_exact(&mut fields).await.unwrap();
    assert!(fields.windows(6).any(|w| w == b"28000\0"));
    assert!(fields.windows(12).any(|w| w == b"TLS required"));
    proxy.shutdown().await;
    backend.abort();
}

async fn write_packet<S: AsyncWrite + Unpin>(stream: &mut S, sequence: u8, payload: &[u8]) {
    let length = u32::try_from(payload.len()).unwrap().to_le_bytes();
    stream
        .write_all(&[length[0], length[1], length[2], sequence])
        .await
        .unwrap();
    stream.write_all(payload).await.unwrap();
}
async fn read_packet<S: AsyncRead + Unpin>(stream: &mut S) -> (u8, Vec<u8>) {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.unwrap();
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]);
    let mut body = vec![0; usize::try_from(length).unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    (header[3], body)
}
fn greeting() -> Vec<u8> {
    let mut payload = b"\x0a8.0-mock\0".to_vec();
    payload.extend(1_u32.to_le_bytes());
    payload.extend(b"12345678\0");
    payload.extend(0_u16.to_le_bytes());
    payload.extend([33, 2, 0, 0, 0, 21]);
    payload.extend([0; 10]);
    payload.extend(b"abcdefghijkl\0mysql_native_password\0");
    payload
}

#[tokio::test]
async fn mysql_tls_auth_sequence_reconciliation_and_query() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        write_packet(&mut stream, 0, &greeting()).await;
        let (sequence, body) = read_packet(&mut stream).await;
        assert_eq!(sequence, 1);
        assert_eq!(
            body[1] & 8,
            0,
            "CLIENT_SSL must be cleared for plaintext backend"
        );
        write_packet(&mut stream, 2, b"\x00\x00\x00\x02\x00\x00\x00").await;
        let (sequence, body) = read_packet(&mut stream).await;
        assert_eq!(sequence, 0);
        assert_eq!(body, b"\x03SELECT 1");
        write_packet(&mut stream, 1, b"result").await;
    });
    let proxy = common::Running::new(config(address, TcpTlsMode::Mysql)).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    let (sequence, hello) = read_packet(&mut client).await;
    assert_eq!(sequence, 0);
    // protocol(1), version(9), connection id(4), auth seed(8), filler(1)
    let offset = 1 + b"8.0-mock\0".len() + 4 + 8 + 1;
    assert_ne!(hello[offset + 1] & 8, 0);
    let mut request = vec![0; 32];
    request[..4].copy_from_slice(&0x0800_u32.to_le_bytes());
    write_packet(&mut client, 1, &request).await;
    let mut client = tls(client, "localhost").await;
    request.extend(b"user\0");
    write_packet(&mut client, 2, &request).await;
    let (sequence, body) = read_packet(&mut client).await;
    assert_eq!(sequence, 3);
    assert_eq!(body[0], 0);
    write_packet(&mut client, 0, b"\x03SELECT 1").await;
    let (sequence, body) = read_packet(&mut client).await;
    assert_eq!(sequence, 1);
    assert_eq!(body, b"result");
    backend.await.unwrap();
    drop(client);
    proxy.shutdown().await;
}

#[tokio::test]
async fn mysql_require_tls_error_packet() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        write_packet(&mut stream, 0, &greeting()).await;
        let mut byte = [0];
        let _ = stream.read(&mut byte).await;
    });
    let proxy = common::Running::new(config(address, TcpTlsMode::Mysql)).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    read_packet(&mut client).await;
    write_packet(&mut client, 1, &[0; 32]).await;
    let (sequence, body) = read_packet(&mut client).await;
    assert_eq!(sequence, 2);
    assert_eq!(body[0], 0xff);
    assert_eq!(&body[1..3], &1045_u16.to_le_bytes());
    assert_eq!(&body[3..], b"#28000TLS connection required");
    drop(client);
    proxy.shutdown().await;
    backend.abort();
}

#[test]
fn client_hello_parser_rejects_all_truncated_inputs_without_panicking() {
    for length in 0..100 {
        assert!(vaelway_proxy::l4::parse_client_hello_sni(&vec![0; length]).is_err());
    }
}

#[tokio::test]
async fn raw_tls_reencrypts_to_tls_backend() {
    let (address, backend) = echo_backend(true, b"PONG").await;
    let mut config = config(address, TcpTlsMode::RawTls);
    config.tcp_services.get_mut("db").unwrap().upstream_tls = UpstreamTlsConfig {
        enabled: true,
        insecure_skip_verify: true,
        server_name: Some("a.db.local".into()),
        ..UpstreamTlsConfig::default()
    };
    let proxy = common::Running::new(config).await;
    let stream = TcpStream::connect(proxy.address).await.unwrap();
    ping(&mut tls(stream, "localhost").await, b"PONG").await;
    proxy.shutdown().await;
    backend.abort();
}

fn backend_acceptor() -> TlsAcceptor {
    common::ring();
    let resolver = Arc::new(DynamicCertResolver::new_ring());
    let cert = DevCa::generate_self_signed(&["a.db.local".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&cert).unwrap();
    TlsAcceptor::from(
        resolver
            .build_server_config_with_alpn(
                &vaelway_core::config::TlsConfig::default(),
                vec![b"postgresql".to_vec()],
            )
            .unwrap(),
    )
}

#[tokio::test]
async fn postgres_upstream_sslrequest_and_direct_reencryption() {
    for direct in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = backend_acceptor();
        let backend = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            if !direct {
                let mut request = [0; 8];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
                stream.write_all(b"S").await.unwrap();
            }
            let mut stream = acceptor.accept(stream).await.unwrap();
            if direct {
                assert_eq!(
                    stream.get_ref().1.alpn_protocol(),
                    Some(b"postgresql".as_slice())
                );
            }
            let mut startup = [0; 8];
            stream.read_exact(&mut startup).await.unwrap();
            assert_eq!(startup, [0, 0, 0, 8, 0, 3, 0, 0]);
            stream.write_all(b"R\0\0\0\x08\0\0\0\0").await.unwrap();
            exchange_backend(&mut stream, b"PONG").await;
        });
        let mut config = config(address, TcpTlsMode::Postgres);
        config.tcp_services.get_mut("db").unwrap().upstream_tls = UpstreamTlsConfig {
            enabled: true,
            insecure_skip_verify: true,
            postgres_direct: direct,
            ..UpstreamTlsConfig::default()
        };
        let proxy = common::Running::new(config).await;
        let stream = TcpStream::connect(proxy.address).await.unwrap();
        let mut stream = tls(stream, "localhost").await;
        stream.write_all(&[0, 0, 0, 8, 0, 3, 0, 0]).await.unwrap();
        let mut auth = [0; 9];
        stream.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, b"R\0\0\0\x08\0\0\0\0");
        ping(&mut stream, b"PONG").await;
        drop(stream);
        backend.await.unwrap();
        proxy.shutdown().await;
    }
}

#[tokio::test]
async fn postgres_upstream_tls_preserves_scram_after_notice_and_forwards_cancel() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = backend_acceptor();
        let backend = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let len = stream.read_u32().await.unwrap();
            let mut body = vec![0; (len - 4) as usize];
            stream.read_exact(&mut body).await.unwrap();
            if cancel {
                assert_eq!(len, 16);
                assert_eq!(&body[..4], &0x04d2_162e_u32.to_be_bytes());
                return;
            }
            assert_eq!(body, [0, 3, 0, 0]);
            stream.write_all(b"N\0\0\0\x05\0").await.unwrap();
            let payload = b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0";
            stream.write_u8(b'R').await.unwrap();
            stream
                .write_u32(u32::try_from(payload.len() + 4).unwrap())
                .await
                .unwrap();
            stream.write_all(payload).await.unwrap();
            stream.flush().await.unwrap();
            exchange_backend(&mut stream, b"PONG").await;
        });
        let mut cfg = config(address, TcpTlsMode::Postgres);
        cfg.tcp_services.get_mut("db").unwrap().upstream_tls = UpstreamTlsConfig {
            enabled: true,
            insecure_skip_verify: true,
            postgres_direct: true,
            ..UpstreamTlsConfig::default()
        };
        let proxy = common::Running::new(cfg).await;
        let mut client = tls(
            TcpStream::connect(proxy.address).await.unwrap(),
            "localhost",
        )
        .await;
        if cancel {
            client
                .write_all(&[0, 0, 0, 16, 4, 210, 22, 46, 0, 0, 0, 1, 0, 0, 0, 2])
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), backend)
                .await
                .unwrap()
                .unwrap();
        } else {
            client.write_all(&[0, 0, 0, 8, 0, 3, 0, 0]).await.unwrap();
            let mut notice = [0; 6];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut notice))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&notice, b"N\0\0\0\x05\0");
            assert_eq!(client.read_u8().await.unwrap(), b'R');
            let len = client.read_u32().await.unwrap();
            let mut payload = vec![0; (len - 4) as usize];
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0");
            ping(&mut client, b"PONG").await;
            backend.await.unwrap();
        }
        drop(client);
        proxy.shutdown().await;
    }
}

#[tokio::test]
async fn mysql_upstream_tls_keeps_sequence_ids() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = backend_acceptor();
    let backend = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hello = greeting();
        let offset = 1 + b"8.0-mock\0".len() + 4 + 8 + 1;
        hello[offset + 1] |= 8;
        write_packet(&mut stream, 0, &hello).await;
        let (sequence, body) = read_packet(&mut stream).await;
        assert_eq!(sequence, 1);
        assert_eq!(body.len(), 32);
        let mut stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(read_packet(&mut stream).await.0, 2);
        write_packet(&mut stream, 3, b"\x00").await;
        assert_eq!(
            read_packet(&mut stream).await,
            (0, b"\x03SELECT 1".to_vec())
        );
        write_packet(&mut stream, 1, b"result").await;
    });
    let mut config = config(address, TcpTlsMode::Mysql);
    config.tcp_services.get_mut("db").unwrap().upstream_tls = UpstreamTlsConfig {
        enabled: true,
        insecure_skip_verify: true,
        ..UpstreamTlsConfig::default()
    };
    let proxy = common::Running::new(config).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    read_packet(&mut client).await;
    let mut reply = [0; 32];
    reply[..4].copy_from_slice(&0x0800_u32.to_le_bytes());
    write_packet(&mut client, 1, &reply).await;
    let mut client = tls(client, "localhost").await;
    write_packet(&mut client, 2, &reply).await;
    assert_eq!(read_packet(&mut client).await, (3, vec![0]));
    write_packet(&mut client, 0, b"\x03SELECT 1").await;
    assert_eq!(read_packet(&mut client).await, (1, b"result".to_vec()));
    backend.await.unwrap();
    drop(client);
    proxy.shutdown().await;
}

#[tokio::test]
async fn mysql_auth_switch_and_fast_auth_sequence_relay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        write_packet(&mut stream, 0, &greeting()).await;
        assert_eq!(read_packet(&mut stream).await.0, 1);
        write_packet(&mut stream, 2, b"\xfecaching_sha2_password\0seed\0").await;
        assert_eq!(
            read_packet(&mut stream).await,
            (3, b"auth-response".to_vec())
        );
        write_packet(&mut stream, 4, b"\x01\x03").await;
        write_packet(&mut stream, 5, b"\x00").await;
    });
    let proxy = common::Running::new(config(address, TcpTlsMode::Mysql)).await;
    let mut client = TcpStream::connect(proxy.address).await.unwrap();
    read_packet(&mut client).await;
    let mut reply = [0; 32];
    reply[..4].copy_from_slice(&0x0800_u32.to_le_bytes());
    write_packet(&mut client, 1, &reply).await;
    let mut client = tls(client, "localhost").await;
    write_packet(&mut client, 2, &reply).await;
    assert_eq!(read_packet(&mut client).await.0, 3);
    write_packet(&mut client, 4, b"auth-response").await;
    assert_eq!(read_packet(&mut client).await, (5, vec![1, 3]));
    assert_eq!(read_packet(&mut client).await, (6, vec![0]));
    backend.await.unwrap();
    drop(client);
    proxy.shutdown().await;
}

#[tokio::test]
async fn tcp_service_direct_ip_filter_drops_before_tls_handshake() {
    let (address, backend) = echo_backend(false, b"PONG").await;
    let mut cfg = config(address, TcpTlsMode::RawTls);
    cfg.ip_lists.insert(
        "tcp_deny".into(),
        IpListConfig::Inline {
            cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    cfg.tcp_services.get_mut("db").unwrap().ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["tcp_deny".into()],
        ..IpFilterConfig::default()
    });
    let proxy = common::Running::new(cfg).await;
    proxy
        .engine
        .ip_lists()
        .upsert_list("tcp_deny", IpListSourceKind::Inline, 10, false);
    proxy
        .engine
        .ip_lists()
        .update_compiled("tcp_deny", &["127.0.0.1/32".parse().unwrap()], None, 1)
        .unwrap();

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
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn tcp_service_sni_ip_filter_drops_before_tls_handshake() {
    let (addr_a, backend_a) = echo_backend(false, b"PONGA").await;
    let (addr_b, backend_b) = echo_backend(false, b"PONGB").await;
    let mut cfg = config(addr_a, TcpTlsMode::RawTls);
    cfg.ip_lists.insert(
        "tcp_deny".into(),
        IpListConfig::Inline {
            cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    let svc_a = cfg.tcp_services.get_mut("db").unwrap();
    svc_a.sni = vec!["a.db.local".into()];
    svc_a.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["tcp_deny".into()],
        ..IpFilterConfig::default()
    });
    cfg.tcp_services.insert(
        "db_b".into(),
        TcpServiceConfig {
            listener: "test".into(),
            mode: TcpTlsMode::RawTls,
            sni: vec!["b.db.local".into()],
            upstreams: vec![UpstreamConfig {
                address: addr_b.to_string(),
                ..UpstreamConfig::default()
            }],
            ..TcpServiceConfig::default()
        },
    );
    let proxy = common::Running::new(cfg).await;
    proxy
        .engine
        .ip_lists()
        .upsert_list("tcp_deny", IpListSourceKind::Inline, 10, false);
    proxy
        .engine
        .ip_lists()
        .update_compiled("tcp_deny", &["127.0.0.1/32".parse().unwrap()], None, 1)
        .unwrap();

    let connector = TlsConnector::from(
        build_upstream_tls_config(&UpstreamTlsConfig {
            insecure_skip_verify: true,
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );
    let denied = connector
        .connect(
            ServerName::try_from("a.db.local".to_owned()).unwrap(),
            TcpStream::connect(proxy.address).await.unwrap(),
        )
        .await;
    assert!(
        denied.is_err(),
        "denied SNI service must drop before TLS ServerHello"
    );

    let mut allowed = tls(
        TcpStream::connect(proxy.address).await.unwrap(),
        "b.db.local",
    )
    .await;
    ping(&mut allowed, b"PONGB").await;

    drop(allowed);
    proxy.shutdown().await;
    backend_a.abort();
    backend_b.abort();
}

#[tokio::test]
async fn tcp_global_ip_filter_enforces_peer_ip_even_with_use_forwarded_ip_enabled() {
    let (address, backend) = echo_backend(false, b"PONG").await;
    let mut cfg = config(address, TcpTlsMode::RawTls);
    cfg.ip_lists.insert(
        "global_deny".into(),
        IpListConfig::Inline {
            cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    cfg.security.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["global_deny".into()],
        ..IpFilterConfig::default()
    });
    cfg.security.ip_filter_use_forwarded_ip = true;

    let proxy = common::Running::new(cfg).await;
    proxy
        .engine
        .ip_lists()
        .upsert_list("global_deny", IpListSourceKind::Inline, 10, false);
    proxy
        .engine
        .ip_lists()
        .update_compiled("global_deny", &["127.0.0.1/32".parse().unwrap()], None, 1)
        .unwrap();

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
    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn proxy_protocol_untrusted_peer_closed_immediately_on_l4() {
    let (address, backend) = echo_backend(false, b"PONG").await;
    let mut cfg = config(address, TcpTlsMode::Tcp);
    cfg.listeners.get_mut("test").unwrap().proxy_protocol = ProxyProtocolInboundConfig {
        enabled: true,
        trusted_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
        ..Default::default()
    };

    let proxy = common::Running::new(cfg).await;
    let mut raw = TcpStream::connect(proxy.address).await.unwrap();
    let header = encode_outbound_header(
        ProxyProtocolVersion::V2,
        "203.0.113.55:40000".parse().unwrap(),
        proxy.address,
    )
    .unwrap();
    let _ = raw.write_all(&header).await;
    let _ = raw.write_all(b"PING").await;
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
        other => panic!("expected immediate close for untrusted L4 PROXY peer, got {other:?}"),
    }

    proxy.shutdown().await;
    backend.abort();
}

#[tokio::test]
async fn l4_inbound_and_outbound_proxy_protocol_v2_end_to_end() {
    common::ring();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let resolver = Arc::new(DynamicCertResolver::new_ring());
    let cert = DevCa::generate_self_signed(&["a.db.local".into()], 1).unwrap();
    resolver.set_fallback_from_stored(&cert).unwrap();
    let acceptor = TlsAcceptor::from(
        resolver
            .build_server_config_with_alpn(&vaelway_core::config::TlsConfig::default(), vec![])
            .unwrap(),
    );
    let backend_pp_cfg = ProxyProtocolInboundConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    let seen_effective_peer = Arc::new(tokio::sync::Mutex::new(None));
    let seen_effective_peer_srv = seen_effective_peer.clone();

    let backend_task = tokio::spawn(async move {
        let (mut stream, peer) = listener.accept().await.unwrap();
        let local = stream.local_addr().unwrap();
        let parsed = read_inbound_header(&mut stream, peer, local, &backend_pp_cfg)
            .await
            .unwrap();
        *seen_effective_peer_srv.lock().await = Some(parsed.effective_peer);
        let prefixed = PrefixedStream::new(parsed.leftover, stream);
        let mut tls_stream = acceptor.accept(prefixed).await.unwrap();
        exchange_backend(&mut tls_stream, b"PONG_PP").await;
    });

    let mut cfg = config(backend_addr, TcpTlsMode::RawTls);
    cfg.listeners.get_mut("test").unwrap().proxy_protocol = ProxyProtocolInboundConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    {
        let svc = cfg.tcp_services.get_mut("db").unwrap();
        svc.proxy_protocol_out = Some(ProxyProtocolVersion::V2);
        svc.upstream_tls = UpstreamTlsConfig {
            enabled: true,
            insecure_skip_verify: true,
            ..Default::default()
        };
        svc.ip_filter = Some(IpFilterConfig {
            deny: vec!["203.0.113.99/32".parse().unwrap()],
            ..Default::default()
        });
    }

    let proxy = common::Running::new(cfg).await;

    // 1. Denied effective_peer dropped pre-TLS
    let mut denied = TcpStream::connect(proxy.address).await.unwrap();
    let denied_v2 = encode_outbound_header(
        ProxyProtocolVersion::V2,
        "203.0.113.99:40001".parse().unwrap(),
        proxy.address,
    )
    .unwrap();
    let _ = denied.write_all(&denied_v2).await;
    let _ = denied
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 1, 0, 0, 1, 0])
        .await;
    let mut buf = [0_u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), denied.read(&mut buf))
        .await
        .unwrap()
    {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected pre-TLS drop for denied effective_peer, got {other:?}"),
    }

    // 2. Allowed effective_peer: inbound v2 -> TLS termination -> outbound v2 -> upstream TLS
    let client_addr: SocketAddr = "203.0.113.55:42000".parse().unwrap();
    let mut raw = TcpStream::connect(proxy.address).await.unwrap();
    let v2 = encode_outbound_header(ProxyProtocolVersion::V2, client_addr, proxy.address).unwrap();
    raw.write_all(&v2).await.unwrap();
    let mut tls_client = tls(raw, "a.db.local").await;
    ping(&mut tls_client, b"PONG_PP").await;

    assert_eq!(*seen_effective_peer.lock().await, Some(client_addr));

    drop(tls_client);
    proxy.shutdown().await;
    backend_task.abort();
}
