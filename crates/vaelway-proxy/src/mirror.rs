//! Bounded asynchronous traffic mirroring (shadowing).
//!
//! Strict isolation invariants:
//! - Mirroring never blocks or adds latency to the primary response and
//!   never fails the primary request.
//! - Mirroring never mutates primary `auto_rollback`, deployment, circuit
//!   breaker, or passive-health counters; it only records the dedicated
//!   `vaelway_mirror_requests_total{service,slot,outcome}` and
//!   `vaelway_mirror_dropped_total{service,reason}` metrics.
//! - WebSocket upgrades are never mirrored (enforced by the caller).
//! - Memory is bounded: a semaphore permit is acquired *before* any body
//!   bytes are buffered, and streaming bodies are teed only up to
//!   `mirror.max_body_bytes`; oversized shadows are dropped whole, never
//!   truncated-and-sent.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use vaelway_core::config::{TrafficMirrorConfig, UpstreamProtocol};
use vaelway_core::snapshot::{CompiledRoute, RuntimeSnapshot};

use crate::engine::ActiveGeneration;
use crate::l7::{BoxError, ProxyBody};

const MAX_DRAIN_BYTES: usize = 64 * 1024;

/// Per-route mirroring state for one published generation.
#[derive(Debug)]
struct RouteMirrorState {
    semaphore: Arc<Semaphore>,
    seq: AtomicU64,
}

impl RouteMirrorState {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "percentage is clamped by the guards above to (0, 100)"
    )]
    fn sampled(&self, percentage: f64) -> bool {
        if percentage <= 0.0 {
            return false;
        }
        if percentage >= 100.0 {
            // Still advance the sequence so behaviour is uniform.
            self.seq.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let raw = self.seq.fetch_add(1, Ordering::Relaxed);
        // splitmix64 finalizer over the counter (lock-free sampling).
        let mut z = raw.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let threshold = (percentage * 100.0).round() as u64;
        z % 10_000 < threshold
    }
}

/// Per-generation bounded mirror dispatcher, keyed by route name.
#[derive(Debug, Default)]
pub(crate) struct MirrorDispatcher {
    routes: BTreeMap<String, Arc<RouteMirrorState>>,
}

impl MirrorDispatcher {
    pub(crate) fn new(snapshot: &RuntimeSnapshot) -> Self {
        let mut routes = BTreeMap::new();
        for (name, route) in &snapshot.config.routes {
            if let Some(mirror) = &route.mirror {
                let permits = mirror.max_in_flight.clamp(1, 65_536);
                routes.insert(
                    name.clone(),
                    Arc::new(RouteMirrorState {
                        semaphore: Arc::new(Semaphore::new(permits)),
                        seq: AtomicU64::new(0),
                    }),
                );
            }
        }
        Self { routes }
    }

    /// Samples and try-acquires a permit for `route`. Returns the context
    /// plus permit on success; `None` (after recording a drop metric where
    /// applicable) when mirroring is disabled for the route, not sampled,
    /// or saturated. Never blocks and never queues.
    #[allow(dead_code, reason = "kept as single-call sampling+permit convenience")]
    pub(crate) fn try_begin(
        &self,
        route: &CompiledRoute,
        ctx: MirrorContext,
    ) -> Option<(MirrorContext, OwnedSemaphorePermit)> {
        let permit = self.try_acquire_permit(route)?;
        Some((ctx, permit))
    }

    /// Samples and try-acquires a permit for `route` without building any
    /// mirror context. Callers build `MirrorContext` only on success, so
    /// unsampled/saturated requests pay zero header/config cloning.
    pub(crate) fn try_acquire_permit(&self, route: &CompiledRoute) -> Option<OwnedSemaphorePermit> {
        let config = route.mirror.as_ref()?;
        let state = self.routes.get(&route.name)?;
        if !state.sampled(config.percentage) {
            return None;
        }
        if let Ok(permit) = Arc::clone(&state.semaphore).try_acquire_owned() {
            Some(permit)
        } else {
            metrics::counter!(
                "vaelway_mirror_dropped_total",
                "service" => config.service.clone(),
                "reason" => "queue_full"
            )
            .increment(1);
            None
        }
    }
}

/// Everything needed to send one shadow request, captured before dispatch.
pub(crate) struct MirrorContext {
    generation: Arc<ActiveGeneration>,
    config: TrafficMirrorConfig,
    method: Method,
    /// Rewritten upstream path-and-query (e.g. `"/v1/a?q=1"`).
    path_and_query: String,
    headers: HeaderMap,
    host: String,
    client_ip: IpAddr,
    proxy_addrs: (SocketAddr, SocketAddr),
}

impl MirrorContext {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        generation: Arc<ActiveGeneration>,
        config: TrafficMirrorConfig,
        method: Method,
        path_and_query: String,
        headers: HeaderMap,
        host: String,
        client_ip: IpAddr,
        proxy_addrs: (SocketAddr, SocketAddr),
    ) -> Self {
        Self {
            generation,
            config,
            method,
            path_and_query,
            headers,
            host,
            client_ip,
            proxy_addrs,
        }
    }
}

/// Returns a sanitized copy of request headers for shadowing: hop-by-hop
/// headers, the `Connection`-listed tokens, `host`/`content-length` (both
/// re-derived at send time), and every configured `strip_headers` entry are
/// removed; `X-Vaelway-Mirrored: true` is injected.
pub(crate) fn sanitized_headers(source: &HeaderMap, strip_headers: &[String]) -> HeaderMap {
    let mut headers = source.clone();
    let connection_tokens: Vec<String> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for token in connection_tokens {
        headers.remove(token);
    }
    for name in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "connection",
        "content-length",
        "host",
        "expect",
    ] {
        headers.remove(name);
    }
    if headers
        .get("te")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.eq_ignore_ascii_case("trailers"))
    {
        headers.remove("te");
    }
    for name in strip_headers {
        if let Ok(name) = HeaderName::try_from(name.as_str()) {
            headers.remove(name);
        }
    }
    headers.insert(
        HeaderName::from_static("x-vaelway-mirrored"),
        HeaderValue::from_static("true"),
    );
    headers
}

fn dropped(service: &str, reason: &'static str) {
    metrics::counter!(
        "vaelway_mirror_dropped_total",
        "service" => service.to_owned(),
        "reason" => reason
    )
    .increment(1);
}

/// Spawns the asynchronous shadow send, holding `permit` until completion.
pub(crate) fn spawn_mirror(ctx: MirrorContext, body: Bytes, permit: OwnedSemaphorePermit) {
    tokio::spawn(async move {
        let _permit = permit;
        let config = ctx.config.clone();
        let Some(service) = ctx
            .generation
            .snapshot
            .services
            .get(&config.service)
            .cloned()
        else {
            dropped(&config.service, "no_backend");
            return;
        };
        let Some((slot, address)) = ctx.generation.health.select_mirror_upstream(
            &service,
            config.slot.as_deref(),
            ctx.client_ip,
        ) else {
            dropped(&config.service, "no_backend");
            return;
        };
        let scheme = if service.protocol == UpstreamProtocol::Https || service.tls_upstream.enabled
        {
            "https"
        } else {
            "http"
        };
        let Ok(uri) = format!("{scheme}://{address}{}", ctx.path_and_query).parse() else {
            dropped(&config.service, "no_backend");
            return;
        };
        let mut request = Request::new(Full::new(body).map_err(|never| match never {}).boxed());
        *request.method_mut() = ctx.method.clone();
        *request.uri_mut() = uri;
        *request.headers_mut() = ctx.headers.clone();
        let upstream_host = service
            .upstream_host
            .as_deref()
            .unwrap_or(if service.preserve_host {
                ctx.host.as_str()
            } else {
                address.as_str()
            })
            .to_owned();
        if matches!(
            service.protocol,
            UpstreamProtocol::Http1 | UpstreamProtocol::Https
        ) && let Ok(value) = HeaderValue::try_from(upstream_host.as_str())
        {
            request
                .headers_mut()
                .insert(HeaderName::from_static("host"), value);
        }
        if matches!(
            service.protocol,
            UpstreamProtocol::H2c | UpstreamProtocol::Grpc
        ) {
            *request.version_mut() = http::Version::HTTP_2;
        }
        let generation = ctx.generation.clone();
        let proxy_addrs = ctx.proxy_addrs;
        // One deadline covers both the send (up to response headers) and the
        // bounded body drain: a shadow that sends headers immediately and
        // then stalls mid-body must still time out cleanly, releasing the
        // semaphore permit and the generation clone held by this task.
        let shadow = async move {
            match generation
                .clients
                .send(&service, &address, request, proxy_addrs)
                .await
            {
                Err(_) => "error",
                Ok(mut response) => {
                    // Drain and discard at most 64 KiB so keepalive connections
                    // stay clean without unbounded reads.
                    let mut drained = 0_usize;
                    let body = response.body_mut();
                    while drained <= MAX_DRAIN_BYTES {
                        match body.frame().await {
                            Some(Ok(frame)) => {
                                drained += frame.data_ref().map_or(0, Bytes::len);
                            }
                            _ => break,
                        }
                    }
                    "ok"
                }
            }
        };
        let outcome = match tokio::time::timeout(config.timeout.as_duration(), shadow).await {
            Err(_) => "timeout",
            Ok(outcome) => outcome,
        };
        metrics::counter!(
            "vaelway_mirror_requests_total",
            "service" => config.service.clone(),
            "slot" => slot,
            "outcome" => outcome
        )
        .increment(1);
    });
}

/// Streaming tee wrapping the primary request body. Forwards every frame to
/// the primary upstream immediately; accumulates a shadow copy only while
/// it fits within `max_bytes`. On clean EOF it spawns the shadow send; on
/// overflow or error the shadow copy and permit are dropped without
/// sending anything truncated.
pub(crate) struct MirrorTeeBody {
    inner: ProxyBody,
    ctx: Option<MirrorContext>,
    permit: Option<OwnedSemaphorePermit>,
    buf: BytesMut,
    max_bytes: usize,
    overflowed: bool,
    finished: bool,
}

impl MirrorTeeBody {
    pub(crate) fn new(
        inner: ProxyBody,
        ctx: MirrorContext,
        permit: OwnedSemaphorePermit,
        max_bytes: usize,
    ) -> Self {
        Self {
            inner,
            ctx: Some(ctx),
            permit: Some(permit),
            buf: BytesMut::new(),
            max_bytes,
            overflowed: false,
            finished: false,
        }
    }

    /// Spawns the shadow send if the primary body already ended cleanly.
    fn spawn_if_ended(&mut self) {
        if self.finished || self.overflowed {
            return;
        }
        if let (Some(ctx), Some(permit)) = (self.ctx.take(), self.permit.take())
            && self.inner.is_end_stream()
        {
            let body = std::mem::take(&mut self.buf).freeze();
            spawn_mirror(ctx, body, permit);
        }
    }

    fn service_name(&self) -> String {
        self.ctx
            .as_ref()
            .map_or_else(String::new, |c| c.config.service.clone())
    }
}

impl Drop for MirrorTeeBody {
    fn drop(&mut self) {
        // Some clients never poll an empty body to EOF (they observe
        // `is_end_stream`/size hints and drop it). If the inner body had
        // already ended, every frame was forwarded, so spawn the shadow
        // here; otherwise the permit simply drops with the aborted body.
        self.spawn_if_ended();
        self.permit.take();
    }
}

impl Body for MirrorTeeBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(error))) => {
                this.finished = true;
                // Primary failed/aborted: drop the permit without sending a
                // truncated shadow request (permit drops with `this`).
                this.permit.take();
                this.ctx.take();
                this.buf = BytesMut::new();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if !this.overflowed
                    && let Some(data) = frame.data_ref()
                {
                    if this
                        .buf
                        .len()
                        .checked_add(data.len())
                        .is_some_and(|n| n <= this.max_bytes)
                    {
                        this.buf.extend_from_slice(data);
                    } else {
                        let service = this.service_name();
                        this.overflowed = true;
                        this.buf = BytesMut::new();
                        this.permit.take();
                        this.ctx.take();
                        dropped(&service, "body_too_large");
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.finished = true;
                if !this.overflowed
                    && let (Some(ctx), Some(permit)) = (this.ctx.take(), this.permit.take())
                {
                    let body = std::mem::take(&mut this.buf).freeze();
                    spawn_mirror(ctx, body, permit);
                }
                Poll::Ready(None)
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        // Report `false` until the tee itself observes EOF/error: otherwise
        // clients may skip polling an empty body entirely and the shadow
        // send on EOF would never fire for bodyless requests.
        self.finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampling_bounds() {
        let state = RouteMirrorState {
            semaphore: Arc::new(Semaphore::new(1)),
            seq: AtomicU64::new(0),
        };
        for _ in 0..16 {
            assert!(state.sampled(100.0));
            assert!(!state.sampled(0.0));
        }
        let mut sampled = 0_usize;
        for _ in 0..10_000 {
            if state.sampled(10.0) {
                sampled += 1;
            }
        }
        // 10% over 10k draws should land well within a generous band.
        assert!((800..=1200).contains(&sampled), "sampled={sampled}");
    }

    #[test]
    fn sanitized_headers_strip_and_mark() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer secret"));
        headers.insert("cookie", HeaderValue::from_static("session=x"));
        headers.insert("x-keep", HeaderValue::from_static("yes"));
        headers.insert("connection", HeaderValue::from_static("keep-alive, X-Hop"));
        headers.insert("x-hop", HeaderValue::from_static("gone"));
        headers.insert("host", HeaderValue::from_static("example.com"));
        headers.insert("content-length", HeaderValue::from_static("42"));
        headers.insert("x-vaelway-mirrored", HeaderValue::from_static("false"));
        let out = sanitized_headers(&headers, &["Authorization".to_owned(), "Cookie".to_owned()]);
        assert!(!out.contains_key("authorization"));
        assert!(!out.contains_key("cookie"));
        assert!(!out.contains_key("x-hop"));
        assert!(!out.contains_key("connection"));
        assert!(!out.contains_key("host"));
        assert!(!out.contains_key("content-length"));
        assert_eq!(out["x-keep"], "yes");
        assert_eq!(out["x-vaelway-mirrored"], "true");
        // Source is untouched.
        assert!(headers.contains_key("authorization"));
    }
    #[tokio::test]
    async fn mirror_tee_abort_releases_permit_without_mirroring() {
        use std::collections::BTreeMap;
        use vaelway_core::config::VaelwayConfig;
        use vaelway_core::snapshot::RuntimeSnapshot;
        let snapshot = Arc::new(
            RuntimeSnapshot::compile(
                "mirror-abort",
                1,
                VaelwayConfig::default(),
                &BTreeMap::new(),
            )
            .unwrap(),
        );
        let generation = Arc::new(crate::engine::ActiveGeneration::new(
            snapshot.clone(),
            crate::l7::CompiledRouter::new(snapshot).unwrap(),
            Arc::new(crate::health::HealthRegistry::new(Arc::new(
                RuntimeSnapshot::compile(
                    "mirror-abort-h",
                    1,
                    VaelwayConfig::default(),
                    &BTreeMap::new(),
                )
                .unwrap(),
            ))),
        ));
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
        let ctx = MirrorContext::new(
            generation,
            TrafficMirrorConfig {
                service: "shadow".into(),
                ..TrafficMirrorConfig::default()
            },
            Method::POST,
            "/".into(),
            HeaderMap::new(),
            "localhost".into(),
            "127.0.0.1".parse().unwrap(),
            (
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:2".parse().unwrap(),
            ),
        );
        let frames = vec![Ok::<_, BoxError>(Frame::data(Bytes::from_static(
            b"partial",
        )))];
        let inner = http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed();
        let mut tee = MirrorTeeBody::new(inner, ctx, permit, 1024);
        // Poll exactly one frame (partial body), then abort by dropping.
        let first = tee.frame().await.expect("one frame").unwrap();
        assert_eq!(first.data_ref().map(Bytes::len), Some(7));
        drop(tee);
        // Permit must be released (semaphore back to 1) and no shadow sent
        // (service "shadow" does not exist; abort path drops ctx silently).
        assert!(
            Arc::clone(&semaphore).try_acquire_owned().is_ok(),
            "permit leaked on abort"
        );
    }
}
