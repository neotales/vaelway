//! HTTP/3 over QUIC (`quinn` + `h3` on `ring`) serving via the shared L7 pipeline.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use vaelway_core::config::{Http3Config, ListenerProtocol, TlsConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::snapshot::CompiledListener;
use vaelway_tls::DynamicCertResolver;

use crate::engine::ProxyEngine;
use crate::l7::{BoxError, L7Context, ProxyBody};

type H3RecvStream = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;
type H3SendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// Builds a bounded QUIC [`quinn::ServerConfig`] for HTTP/3.
pub(crate) fn build_server_config(
    resolver: &Arc<DynamicCertResolver>,
    tls_cfg: &TlsConfig,
    http3: &Http3Config,
) -> Result<quinn::ServerConfig, VaelwayError> {
    let crypto = resolver.build_quic_server_config(tls_cfg, http3.enable_0rtt)?;
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(http3.max_concurrent_bidi_streams.into())
        .stream_receive_window((1024_u32 * 1024).into())
        .receive_window((4_u32 * 1024 * 1024).into());
    if let Ok(idle) = quinn::IdleTimeout::try_from(http3.max_idle_timeout.0) {
        transport.max_idle_timeout(Some(idle));
    }
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Binds a UDP socket and creates a QUIC endpoint, returning the actual UDP address.
pub(crate) fn bind_endpoint(
    resolver: &Arc<DynamicCertResolver>,
    tls_cfg: &TlsConfig,
    http3: &Http3Config,
    udp_bind: SocketAddr,
) -> Result<(quinn::Endpoint, SocketAddr), VaelwayError> {
    let server_config = build_server_config(resolver, tls_cfg, http3)?;
    let socket = std::net::UdpSocket::bind(udp_bind)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let addr = endpoint.local_addr()?;
    Ok((endpoint, addr))
}

enum H3RecvState {
    Data(Box<H3RecvStream>),
    Done,
}

/// Wraps an HTTP/3 receive stream as a streaming [`ProxyBody`] (no full buffering).
fn h3_body(recv: H3RecvStream) -> ProxyBody {
    let stream =
        futures_util::stream::unfold(H3RecvState::Data(Box::new(recv)), |state| async move {
            match state {
                H3RecvState::Data(mut stream) => match stream.recv_data().await {
                    Ok(Some(mut buf)) => {
                        let bytes = buf.copy_to_bytes(buf.remaining());
                        Some((Ok(Frame::data(bytes)), H3RecvState::Data(stream)))
                    }
                    Ok(None) => match stream.recv_trailers().await {
                        Ok(Some(trailers)) => {
                            Some((Ok(Frame::trailers(trailers)), H3RecvState::Done))
                        }
                        Ok(None) => None,
                        Err(error) => Some((
                            Err(BoxError::from(crate::l4::io_error(error))),
                            H3RecvState::Done,
                        )),
                    },
                    Err(error) => Some((
                        Err(BoxError::from(crate::l4::io_error(error))),
                        H3RecvState::Done,
                    )),
                },
                H3RecvState::Done => None,
            }
        });
    StreamBody::new(stream).boxed()
}

/// Serves one HTTP/3 listener until `shutdown`, then drains via GOAWAY.
pub(crate) async fn serve(
    engine: Arc<ProxyEngine>,
    endpoint: quinn::Endpoint,
    local_dst: SocketAddr,
    config: CompiledListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(http3) = config.http3.clone() else {
        return;
    };
    let semaphore = Arc::new(Semaphore::new(http3.max_incoming.max(1)));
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
                    tracing::debug!(listener = %config.name, %error, "HTTP/3 connection worker failed");
                }
            }
            accepted = endpoint.accept() => {
                let Some(incoming) = accepted else { break; };
                let peer = incoming.remote_address();
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                if engine.pre_tls_denied(peer, ListenerProtocol::Https) {
                    incoming.refuse();
                    continue;
                }
                if http3.require_retry_token && !incoming.remote_address_validated() {
                    let _ = incoming.retry();
                    continue;
                }
                match incoming.accept() {
                    Ok(connecting) => {
                        let engine = engine.clone();
                        let conn_config = config.clone();
                        let shutdown_conn = shutdown.clone();
                        connections.spawn(async move {
                            let _permit = permit;
                            match tokio::time::timeout(
                                conn_config.read_timeout,
                                connecting,
                            )
                            .await
                            {
                                Ok(Ok(conn)) => {
                                    handle_connection(
                                        engine,
                                        conn,
                                        local_dst,
                                        conn_config,
                                        shutdown_conn,
                                    )
                                    .await;
                                }
                                Ok(Err(error)) => {
                                    tracing::debug!(%error, "HTTP/3 handshake failed");
                                }
                                Err(_) => {
                                    tracing::debug!("HTTP/3 handshake timed out");
                                }
                            }
                        });
                    }
                    Err(error) => {
                        tracing::debug!(%error, "HTTP/3 incoming rejected");
                    }
                }
            }
        }
    }
    // quinn 0.11 has no `reject_new_connections`; clearing the server config
    // refuses new handshakes equivalently while existing connections drain.
    endpoint.set_server_config(None);
    let drain = async {
        while let Some(joined) = connections.join_next().await {
            if let Err(error) = joined
                && !error.is_cancelled()
            {
                tracing::debug!(listener = %config.name, %error, "HTTP/3 connection drain failed");
            }
        }
    };
    let _ = tokio::time::timeout(config.drain_timeout, drain).await;
    connections.abort_all();
    endpoint.close(0_u32.into(), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
}

#[expect(
    clippy::large_futures,
    reason = "HTTP/3 connection tasks drive the shared L7 pipeline per request"
)]
async fn handle_connection(
    engine: Arc<ProxyEngine>,
    conn: quinn::Connection,
    local_dst: SocketAddr,
    config: CompiledListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let peer = conn.remote_address();
    let max_field_section_size: u64 = config.http3.as_ref().map_or_else(
        || vaelway_core::config::default_h3_max_header_list_size().as_u64(),
        |h3| h3.max_header_list_size.as_u64(),
    );
    let h3_conn = match h3::server::builder()
        .max_field_section_size(max_field_section_size)
        .build(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(conn) => conn,
        Err(error) => {
            tracing::debug!(listener = %config.name, %error, "HTTP/3 connection setup failed");
            return;
        }
    };
    let mut h3_conn = h3_conn;
    let mut requests = JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            Some(joined) = requests.join_next(), if !requests.is_empty() => {
                if let Err(error) = joined {
                    tracing::debug!(listener = %config.name, peer = %peer, %error, "HTTP/3 request worker failed");
                }
            }
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        // Resolve inside the spawned task (bounded by
                        // read_timeout) so one stalled stream never
                        // head-of-line blocks sibling streams or GOAWAY.
                        let engine = engine.clone();
                        let req_config = config.clone();
                        let listener_name = config.name.clone();
                        let read_timeout = config.read_timeout;
                        requests.spawn(async move {
                            let request_and_stream =
                                tokio::time::timeout(read_timeout, resolver.resolve_request())
                                    .await;
                            match request_and_stream {
                                Ok(Ok((request, stream))) => {
                                    let (send_stream, recv_stream) = stream.split();
                                    serve_request(
                                        engine,
                                        req_config,
                                        peer,
                                        local_dst,
                                        request,
                                        send_stream,
                                        recv_stream,
                                    )
                                    .await;
                                }
                                Ok(Err(error)) => {
                                    tracing::debug!(listener = %listener_name, peer = %peer, %error, "HTTP/3 request resolve failed");
                                }
                                Err(_) => {
                                    tracing::debug!(listener = %listener_name, peer = %peer, "HTTP/3 request resolve timed out");
                                }
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::debug!(listener = %config.name, peer = %peer, %error, "HTTP/3 connection closed");
                        break;
                    }
                }
            }
        }
    }
    let drain = async {
        let _ = h3_conn.shutdown(0).await;
        while let Some(joined) = requests.join_next().await {
            if let Err(error) = joined
                && !error.is_cancelled()
            {
                tracing::debug!(listener = %config.name, peer = %peer, %error, "HTTP/3 request drain failed");
            }
        }
    };
    let _ = tokio::time::timeout(config.drain_timeout, drain).await;
    requests.abort_all();
}

#[expect(
    clippy::large_futures,
    reason = "per-request HTTP/3 stream state drives the shared L7 pipeline"
)]
async fn serve_request(
    engine: Arc<ProxyEngine>,
    config: CompiledListener,
    peer: SocketAddr,
    local_dst: SocketAddr,
    request: http::Request<()>,
    mut send_stream: H3SendStream,
    recv_stream: H3RecvStream,
) {
    let request = request.map(|()| h3_body(recv_stream));
    let ctx = L7Context {
        peer,
        local_dst,
        listener: config,
        alt_svc: None,
        protocol: Some("HTTP/3".to_owned()),
    };
    let response = match crate::l7::handle_proxy_body(engine, ctx, request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let (parts, mut body) = response.into_parts();
    let mut head = http::Response::new(());
    *head.status_mut() = parts.status;
    *head.version_mut() = http::Version::HTTP_3;
    *head.headers_mut() = parts.headers;
    if let Err(error) = send_stream.send_response(head).await {
        tracing::debug!(%error, "HTTP/3 send_response failed");
        return;
    }
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    if let Err(error) = send_stream.send_data(data).await {
                        tracing::debug!(%error, "HTTP/3 send_data failed");
                        return;
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers()
                        && let Err(error) = send_stream.send_trailers(trailers).await
                    {
                        tracing::debug!(%error, "HTTP/3 send_trailers failed");
                        return;
                    }
                }
            },
            Err(error) => {
                tracing::debug!(%error, "HTTP/3 response body failed");
                // Reset the stream instead of a clean FIN so the client
                // observes a stream error for a truncated body.
                send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }
    let _ = send_stream.finish().await;
}
