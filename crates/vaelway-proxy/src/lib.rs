//! L7 HTTP/1.1, HTTP/2, h2c, gRPC, WebSocket, and L4 protocol-aware TLS proxy engine for Vaelway.

mod compress;
mod cors;
pub mod engine;
mod framing;
mod h3;
pub mod health;
pub mod l4;
pub mod l7;
mod mirror;
pub mod proxy_protocol;
mod static_files;

pub use engine::ProxyEngine;
pub use health::{HealthRegistry, SelectedUpstream, UpstreamPoolState};
pub use l4::PrefixedStream;
pub use l7::CompiledRouter;

#[allow(deprecated)]
pub(crate) fn install_ring() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
mod rate_limit;

/// Thin wrappers over production paths for `vaelway-bench` micro-benchmarks.
#[doc(hidden)]
pub mod bench_support {
    use std::net::SocketAddr;

    use bytes::Bytes;
    use http::{HeaderMap, Method, Response};
    use http_body_util::{BodyExt as _, StreamBody};
    use vaelway_core::config::CompressionConfig;
    use vaelway_core::error::VaelwayError;

    use crate::proxy_protocol::InboundProxyResult;

    /// Parses a buffered PROXY protocol v2 header via production `parse_v2_buffered`.
    ///
    /// # Errors
    /// Returns [`VaelwayError`] on malformed/oversized headers.
    pub fn parse_proxy_protocol_v2_bytes(
        buf: &[u8],
        socket_peer: SocketAddr,
        socket_local: SocketAddr,
        max_bytes: usize,
    ) -> Result<Option<InboundProxyResult>, VaelwayError> {
        crate::proxy_protocol::parse_v2_buffered(buf, socket_peer, socket_local, max_bytes)
    }

    /// Encodes an outbound PROXY protocol header via production `encode_outbound_header`.
    ///
    /// # Errors
    /// Returns [`VaelwayError`] on encoding failure.
    pub fn encode_proxy_protocol_header(
        version: vaelway_core::config::ProxyProtocolVersion,
        client_addr: SocketAddr,
        dst_addr: SocketAddr,
    ) -> Result<Vec<u8>, VaelwayError> {
        crate::proxy_protocol::encode_outbound_header(version, client_addr, dst_addr)
    }

    /// Runs production `compress::apply` over `chunks` and collects the compressed body.
    ///
    /// # Errors
    /// Returns a boxed-error string on body failure.
    pub async fn compress_chunks_for_bench(
        chunks: Vec<Bytes>,
        request_headers: &HeaderMap,
        config: &CompressionConfig,
    ) -> Result<Bytes, String> {
        let frames = chunks
            .into_iter()
            .map(|c| Ok::<_, crate::l7::BoxError>(http_body::Frame::data(c)));
        let inner = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        let mut response = Response::new(inner);
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        crate::compress::apply(&mut response, &Method::GET, request_headers, Some(config));
        let collected = response
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?;
        Ok(collected.to_bytes())
    }
}
