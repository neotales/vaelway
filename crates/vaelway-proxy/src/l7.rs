//! Snapshot-bound host/path routing and streaming HTTP forwarding.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use neotales_resilience::{
    GcraLimit, GcraRateLimiter, Permit, SequentialCause, SequentialDecision,
};
use neotales_resilience_http::{may_retry_method, retry_after, retry_status};
use neotales_retry::{Delay, RetryPolicy};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use vaelway_core::config::{
    HeaderMatch, HeaderMutationConfig, HealthCheckConfig, RateLimitKeyBy, UpstreamProtocol,
    host_matches_pattern, normalize_http_path_strict,
};
use vaelway_core::error::VaelwayError;
use vaelway_core::ip_lists::IpListRegistry;
use vaelway_core::snapshot::{
    CompiledHostBucket, CompiledListener, CompiledRoute, CompiledService, RuntimeSnapshot,
};
use vaelway_observability::{AccessLogEntry, SpanKind, SpanRecord, SpanStatusCode, TraceContext};
use vaelway_tls::jwt::{JwksCache, JwtVerifier, JwtVerifyError};
use vaelway_tls::oidc::{OidcClient, OidcError};

use crate::engine::{ActiveGeneration, ProxyEngine};
use crate::health::SelectedUpstream;
use crate::l4::{connect, io_error};
use crate::rate_limit::BoundedRateLimitStore;

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type ProxyBody = BoxBody<Bytes, BoxError>;

pub(crate) fn full(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}
fn response(status: StatusCode, text: &'static str) -> Response<ProxyBody> {
    let mut response = Response::new(full(text));
    *response.status_mut() = status;
    response
}

#[derive(Clone, Debug)]
struct Recorded;
fn recorded(mut response: Response<ProxyBody>) -> Response<ProxyBody> {
    response.extensions_mut().insert(Recorded);
    response
}
#[derive(Clone, Debug)]
struct ApplyCors;
#[derive(Clone, Debug)]
struct AltSvcApplied;
fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}
fn insert(headers: &mut HeaderMap, name: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
        headers.insert(name, value);
    }
}

/// Parses an HTTP authority using the same rules as production host routing.
pub fn routing_host(authority: &str) -> Result<String, VaelwayError> {
    authority
        .parse::<http::uri::Authority>()
        .map(|a| a.host().to_ascii_lowercase())
        .map_err(|error| VaelwayError::Config(format!("invalid host authority: {error}")))
}

#[derive(Debug)]
struct Bucket {
    paths: matchit::Router<Vec<usize>>,
    alternatives: Vec<(matchit::Router<()>, Vec<usize>)>,
    routes: Vec<CompiledRoute>,
}
impl Bucket {
    fn compile(bucket: &CompiledHostBucket) -> Result<Self, VaelwayError> {
        let mut paths = matchit::Router::<Vec<usize>>::new();
        let mut alternatives = Vec::new();
        let mut patterns: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (index, route) in bucket.routes.iter().enumerate() {
            for pattern in &route.paths {
                patterns.entry(pattern).or_default().push(index);
            }
        }
        for (pattern, indices) in patterns {
            let mut matcher = matchit::Router::new();
            matcher
                .insert(pattern, ())
                .map_err(|e| VaelwayError::Proxy(format!("path {pattern}: {e}")))?;
            alternatives.push((matcher, indices.clone()));
            paths
                .insert(pattern, indices)
                .map_err(|e| VaelwayError::Proxy(format!("path {pattern}: {e}")))?;
        }
        Ok(Self {
            paths,
            alternatives,
            routes: bucket.routes.clone(),
        })
    }
    fn find(&self, path: &str, method: &Method, headers: &HeaderMap) -> Option<&CompiledRoute> {
        let matched = self.paths.at(path).ok()?;
        let mut indices = matched.value.clone();
        for (matcher, candidates) in &self.alternatives {
            if matcher.at(path).is_ok() {
                indices.extend(candidates);
            }
        }
        indices.sort_unstable();
        indices.dedup();
        indices
            .iter()
            .map(|i| &self.routes[*i])
            .filter(|r| {
                (r.methods.is_empty() || r.methods.contains(method))
                    && r.headers.iter().all(|(name, rule)| {
                        let value = headers.get(name).and_then(|v| v.to_str().ok());
                        match rule {
                            HeaderMatch::Exact(expected) => value == Some(expected.as_str()),
                            HeaderMatch::Rule {
                                exact,
                                prefix,
                                present,
                            } => {
                                present.is_none_or(|p| p == value.is_some())
                                    && exact.as_ref().is_none_or(|v| value == Some(v.as_str()))
                                    && prefix
                                        .as_ref()
                                        .is_none_or(|v| value.is_some_and(|s| s.starts_with(v)))
                            }
                        }
                    })
            })
            .max_by_key(|r| r.priority)
    }
}

/// Immutable routing table that retains its matching runtime snapshot.
#[derive(Debug)]
pub struct CompiledRouter {
    /// Snapshot used to compile this routing table; requests never mix generations.
    pub snapshot: Arc<RuntimeSnapshot>,
    exact: BTreeMap<String, Bucket>,
    wildcards: Vec<(String, Bucket)>,
    fallback: Bucket,
}
impl CompiledRouter {
    /// Builds deterministic host and `matchit` path buckets.
    ///
    /// # Errors
    /// Returns an error for conflicting or invalid path patterns.
    pub fn new(snapshot: Arc<RuntimeSnapshot>) -> Result<Self, VaelwayError> {
        Ok(Self {
            exact: snapshot
                .http_hosts
                .exact
                .iter()
                .map(|(host, bucket)| Ok((host.clone(), Bucket::compile(bucket)?)))
                .collect::<Result<_, VaelwayError>>()?,
            wildcards: snapshot
                .http_hosts
                .wildcards
                .iter()
                .map(|(host, bucket)| Ok((host.clone(), Bucket::compile(bucket)?)))
                .collect::<Result<_, VaelwayError>>()?,
            fallback: Bucket::compile(&snapshot.http_hosts.fallback)?,
            snapshot,
        })
    }

    /// Matches host precedence, normalized path, method and header predicates.
    pub fn route(
        &self,
        host: &str,
        path: &str,
        method: &Method,
        headers: &HeaderMap,
    ) -> Option<&CompiledRoute> {
        let host = host.to_ascii_lowercase();
        let bucket = self
            .exact
            .get(&host)
            .or_else(|| {
                self.wildcards
                    .iter()
                    .find(|(pattern, _)| host_matches_pattern(&host, pattern))
                    .map(|(_, b)| b)
            })
            .unwrap_or(&self.fallback);
        bucket.find(&strict_request_path(path).ok()?, method, headers)
    }
}

/// Strips untrusted forwarding metadata and appends the socket peer.
pub fn forwarded_headers(
    headers: &mut HeaderMap,
    peer: IpAddr,
    trusted: &[ipnet::IpNet],
    tls: bool,
    host: &str,
) -> IpAddr {
    let empty = IpListRegistry::new();
    forwarded_headers_with_lists(headers, peer, trusted, &[], &empty, tls, host)
}

/// Strips untrusted forwarding metadata and appends the socket peer, consulting both inline
/// `trusted` CIDRs and named `trusted_lists` in [`IpListRegistry`].
pub fn forwarded_headers_with_lists(
    headers: &mut HeaderMap,
    peer: IpAddr,
    trusted: &[ipnet::IpNet],
    trusted_lists: &[String],
    ip_lists: &IpListRegistry,
    tls: bool,
    host: &str,
) -> IpAddr {
    let peer = normalize_ip(peer);
    let (client, chain) = resolve_client_ip(headers, peer, trusted, trusted_lists, ip_lists);
    headers.remove("forwarded");
    let value = chain.map_or_else(|| peer.to_string(), |chain| format!("{chain}, {peer}"));
    insert(headers, "x-forwarded-for", &value);
    insert(
        headers,
        "x-forwarded-proto",
        if tls { "https" } else { "http" },
    );
    insert(headers, "x-forwarded-host", host);
    client
}

fn is_trusted_hop(
    ip: IpAddr,
    trusted: &[ipnet::IpNet],
    trusted_lists: &[String],
    ip_lists: &IpListRegistry,
) -> bool {
    trusted
        .iter()
        .any(|net| vaelway_core::ip_matcher::ip_matches_net(net, ip))
        || ip_lists.matches_any_list(trusted_lists, ip)
}

fn resolve_client_ip(
    headers: &HeaderMap,
    peer: IpAddr,
    trusted: &[ipnet::IpNet],
    trusted_lists: &[String],
    ip_lists: &IpListRegistry,
) -> (IpAddr, Option<String>) {
    let peer = normalize_ip(peer);
    let is_trusted = is_trusted_hop(peer, trusted, trusted_lists, ip_lists);
    let chain = is_trusted
        .then(|| header(headers, "x-forwarded-for"))
        .flatten();
    // Walk right-to-left to the first untrusted hop, not the attacker-controlled left edge.
    let mut client = peer;
    if let Some(chain) = &chain {
        for hop in chain.split(',').rev() {
            if !is_trusted_hop(client, trusted, trusted_lists, ip_lists) {
                break;
            }
            let Ok(ip) = hop.trim().parse::<IpAddr>() else {
                break;
            };
            client = normalize_ip(ip);
        }
    }
    (client, chain)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn mutate(headers: &mut HeaderMap, config: &HeaderMutationConfig) {
    for name in &config.remove {
        headers.remove(name);
    }
    for (name, value) in &config.set {
        insert(headers, name, value);
    }
    for (name, value) in &config.add {
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(name.as_str()),
            HeaderValue::try_from(value.as_str()),
        ) {
            headers.append(name, value);
        }
    }
}

fn hop_headers(headers: &mut HeaderMap, upgrade: bool, protected: &[HeaderName]) {
    let connection: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    for name in connection {
        if (!upgrade || name != "upgrade") && !protected.iter().any(|p| p.as_str() == name) {
            headers.remove(name);
        }
    }
    for name in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    if !upgrade {
        headers.remove("connection");
        headers.remove("upgrade");
    }
    // HTTP/2 permits TE: trailers, and trailers must not be discarded for gRPC.
    if header(headers, "te").is_some_and(|v| !v.eq_ignore_ascii_case("trailers")) {
        headers.remove("te");
    }
}

fn rewrite(route: &CompiledRoute, path: &str) -> Result<String, ()> {
    let mut path = normalize_http_path_strict(path).map_err(|_| ())?;
    if let Some(rewrite) = &route.rewrite {
        if let Some(prefix) = &rewrite.strip_prefix
            && (path == *prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|s| s.starts_with('/')))
        {
            path.drain(..prefix.len());
        }
        if let Some(prefix) = &rewrite.add_prefix {
            path = format!(
                "{}{}",
                prefix.trim_end_matches('/'),
                if path.starts_with('/') {
                    path
                } else {
                    format!("/{path}")
                }
            );
        }
        if let Some(replace) = &rewrite.replace_path {
            path.clone_from(replace);
        }
    }
    if path.is_empty() {
        Ok("/".into())
    } else {
        normalize_http_path_strict(&path).map_err(|_| ())
    }
}

#[derive(Debug)]
struct LimitedIncoming {
    body: ProxyBody,
    exceeded: Arc<AtomicBool>,
}
impl Body for LimitedIncoming {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Ready(Some(Err(error))) => {
                if error.is::<http_body_util::LengthLimitError>() {
                    this.exceeded.store(true, Ordering::Relaxed);
                }
                Poll::Ready(Some(Err(error)))
            }
            other => other,
        }
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

struct ReplayBody {
    frames: VecDeque<Frame<Bytes>>,
    rest: LimitedIncoming,
}
impl Body for ReplayBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(frame) = this.frames.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut this.rest).poll_frame(cx)
    }
}

type BufferedBody = (Bytes, Option<HeaderMap>);

async fn prepare_body(
    mut body: LimitedIncoming,
    cap: Option<usize>,
) -> Result<(Option<BufferedBody>, Option<ProxyBody>), ()> {
    let Some(cap) = cap else {
        return Ok((None, Some(body.boxed())));
    };
    let mut frames = VecDeque::new();
    let mut length = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ())?;
        length += frame.data_ref().map_or(0, Bytes::len);
        frames.push_back(frame);
        if length > cap {
            // Preserve the already consumed frames and stream the remainder exactly once.
            return Ok((None, Some(ReplayBody { frames, rest: body }.boxed())));
        }
    }
    let mut bytes = bytes::BytesMut::with_capacity(length);
    let mut trailers = None;
    for frame in frames {
        match frame.into_data() {
            Ok(data) => bytes.extend_from_slice(&data),
            Err(frame) => {
                trailers = frame.into_trailers().ok();
            }
        }
    }
    Ok((Some((bytes.freeze(), trailers)), None))
}

/// Copies each header value into its own allocation, detaching it from
/// hyper's 8 KiB `BytesMut` read slab. Forwarding slab-backed values (e.g. a
/// changing `Date`) into a downstream HTTP/2 HPACK dynamic table pins whole
/// slabs per persistent connection; owned copies pin only their own bytes.
fn detach_header_values(headers: &mut HeaderMap) {
    for value in headers.values_mut() {
        if let Ok(mut detached) = HeaderValue::from_bytes(value.as_bytes()) {
            if value.is_sensitive() {
                detached.set_sensitive(true);
            }
            *value = detached;
        }
    }
}

/// Detaches header values from upstream HTTP/1.x responses (see
/// [`detach_header_values`]); HTTP/2 responses carry no slab-backed values.
fn detach_response_headers(res: &mut Response<Incoming>) {
    if matches!(res.version(), Version::HTTP_10 | Version::HTTP_11) {
        detach_header_values(res.headers_mut());
    }
}

pub(crate) async fn send(
    service: &CompiledService,
    address: &str,
    request: Request<ProxyBody>,
) -> Result<Response<Incoming>, BoxError> {
    if service.proxy_protocol_out.is_none()
        && matches!(
            service.protocol,
            UpstreamProtocol::Http1 | UpstreamProtocol::Https
        )
    {
        let mut res = build_client(service)?.request(request).await?;
        detach_response_headers(&mut res);
        return Ok(res);
    }
    send_unpooled(service, address, request, None).await
}

type PooledClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    ProxyBody,
>;

#[derive(Debug)]
pub(crate) struct ClientPool {
    clients: std::collections::HashMap<String, tokio::sync::OnceCell<PooledClient>>,
}

impl ClientPool {
    pub(crate) fn new(snapshot: &RuntimeSnapshot) -> Self {
        Self {
            clients: snapshot
                .services
                .keys()
                .map(|name| (name.clone(), tokio::sync::OnceCell::new()))
                .collect(),
        }
    }

    pub(crate) async fn send(
        &self,
        service: &CompiledService,
        address: &str,
        request: Request<ProxyBody>,
        proxy_addrs: (SocketAddr, SocketAddr),
    ) -> Result<Response<Incoming>, BoxError> {
        if service.proxy_protocol_out.is_some() {
            return send_unpooled(service, address, request, Some(proxy_addrs)).await;
        }
        if matches!(
            service.protocol,
            UpstreamProtocol::Http1 | UpstreamProtocol::Https
        ) && let Some(cell) = self.clients.get(&service.name)
        {
            let client = cell
                .get_or_try_init(|| async { build_client(service) })
                .await?;
            let mut res = client.request(request).await?;
            detach_response_headers(&mut res);
            return Ok(res);
        }
        send(service, address, request).await
    }
}

fn build_client(service: &CompiledService) -> Result<PooledClient, BoxError> {
    let mut tls = (*vaelway_tls::build_upstream_tls_config(&service.tls_upstream)?).clone();
    tls.alpn_protocols.clear();
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(service.connect_timeout));
    let mut builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http();
    if let Some(name) = &service.tls_upstream.server_name {
        builder = builder.with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(
            rustls_pki_types::ServerName::try_from(name.clone())?,
        ));
    }
    let connector = builder.enable_http1().enable_http2().wrap_connector(http);
    Ok(
        hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(60))
            .build::<_, ProxyBody>(connector),
    )
}

async fn send_unpooled(
    service: &CompiledService,
    address: &str,
    mut request: Request<ProxyBody>,
    proxy_addrs: Option<(SocketAddr, SocketAddr)>,
) -> Result<Response<Incoming>, BoxError> {
    let mut stream = connect(address, service.connect_timeout).await?;
    if let Some(version) = service.proxy_protocol_out {
        let (client_addr, dst_addr) = match proxy_addrs {
            Some(addrs) => addrs,
            None => (stream.local_addr()?, stream.peer_addr()?),
        };
        let header = crate::proxy_protocol::encode_outbound_header(version, client_addr, dst_addr)?;
        stream.write_all(&header).await?;
        stream.flush().await?;
    }
    let tls = service.protocol == UpstreamProtocol::Https || service.tls_upstream.enabled;
    let io: crate::l4::BoxIo = if tls {
        crate::l4::upstream_tls(
            stream,
            &service.tls_upstream,
            address,
            matches!(
                service.protocol,
                UpstreamProtocol::H2c | UpstreamProtocol::Grpc
            ),
        )
        .await?
    } else {
        Box::new(stream)
    };
    let io = TokioIo::new(io);
    if matches!(
        service.protocol,
        UpstreamProtocol::H2c | UpstreamProtocol::Grpc
    ) {
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "upstream HTTP/2 connection closed");
            }
        });
        Ok(sender.send_request(request).await?)
    } else {
        *request.uri_mut() = request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .parse()?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            if let Err(error) = connection.with_upgrades().await {
                tracing::debug!(%error, "upstream HTTP/1 connection closed");
            }
        });
        let mut res = sender.send_request(request).await?;
        detach_header_values(res.headers_mut());
        Ok(res)
    }
}

pub(crate) async fn probe(
    service: &CompiledService,
    address: &str,
    config: &HealthCheckConfig,
) -> bool {
    let scheme = upstream_scheme(service);
    let uri = format!("{scheme}://{address}{}", config.path);
    let Ok(mut request) = Request::builder()
        .method(config.method.as_str())
        .uri(uri)
        .body(full(""))
    else {
        return false;
    };
    for (name, value) in &config.headers {
        insert(request.headers_mut(), name, value);
    }
    insert(
        request.headers_mut(),
        "host",
        config
            .host
            .as_deref()
            .or(service.upstream_host.as_deref())
            .unwrap_or(address),
    );
    send(service, address, request).await.is_ok_and(|r| {
        if config.expected_statuses.is_empty() {
            (200..400).contains(&r.status().as_u16())
        } else {
            config.expected_statuses.contains(&r.status().as_u16())
        }
    })
}

fn upstream_scheme(service: &CompiledService) -> &'static str {
    if service.protocol == UpstreamProtocol::Https || service.tls_upstream.enabled {
        "https"
    } else {
        "http"
    }
}

fn valid_framing(headers: &HeaderMap) -> bool {
    let mut expected = None;
    for value in headers.get_all("content-length") {
        let Ok(value) = value.to_str() else {
            return false;
        };
        for length in value.split(',') {
            let length = length.trim();
            if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(length) = length.parse::<u64>() else {
                return false;
            };
            if expected.is_some_and(|old| old != length) {
                return false;
            }
            expected = Some(length);
        }
    }
    expected.is_none() || !headers.contains_key("transfer-encoding")
}

fn valid_websocket(headers: &HeaderMap) -> bool {
    header(headers, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && header(headers, "sec-websocket-key").is_some_and(|v| !v.trim().is_empty())
        && header(headers, "sec-websocket-version").as_deref() == Some("13")
        && headers
            .get_all("connection")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
}

#[derive(Debug)]
pub(crate) struct Middleware {
    clients: Mutex<BTreeMap<(u64, String), PooledClient>>,
    limiter: GcraRateLimiter<BoundedRateLimitStore>,
    jwks_cache: Arc<JwksCache>,
    pub(crate) oidc: Arc<OidcClient>,
}
impl Default for Middleware {
    fn default() -> Self {
        Self::new(Arc::new(JwksCache::new(None)))
    }
}

impl Middleware {
    pub(crate) fn new(jwks_cache: Arc<JwksCache>) -> Self {
        let oidc = Arc::new(OidcClient::new(jwks_cache.clone()));
        Self::new_with_oidc(jwks_cache, oidc)
    }
    pub(crate) fn new_with_oidc(jwks_cache: Arc<JwksCache>, oidc: Arc<OidcClient>) -> Self {
        Self {
            clients: Mutex::new(BTreeMap::new()),
            limiter: GcraRateLimiter::new(BoundedRateLimitStore::default()),
            jwks_cache,
            oidc,
        }
    }
}

impl Middleware {
    async fn send(
        &self,
        service: &CompiledService,
        address: &str,
        request: Request<ProxyBody>,
        generation: u64,
    ) -> Result<Response<Incoming>, BoxError> {
        if !matches!(
            service.protocol,
            UpstreamProtocol::Http1 | UpstreamProtocol::Https
        ) {
            return send(service, address, request).await;
        }
        // Never retain old TLS trust/client material across snapshot reloads.
        let key = (generation, service.name.clone());
        let client = {
            let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            if clients.len() >= 128 && !clients.contains_key(&key) {
                clients.clear();
            }
            if !clients.contains_key(&key) {
                clients.insert(key.clone(), build_client(service)?);
            }
            clients[&key].clone()
        };
        let mut res = client.request(request).await?;
        detach_response_headers(&mut res);
        Ok(res)
    }
    #[cfg(test)]
    async fn security(
        &self,
        route: &CompiledRoute,
        headers: &mut HeaderMap,
        ip: IpAddr,
        ip_lists: &IpListRegistry,
    ) -> Result<(), Response<ProxyBody>> {
        let ip = normalize_ip(ip);
        check_route_ip_filter(route, ip, ip_lists)?;
        self.security_after_ip_filter(route, headers, ip).await
    }

    async fn security_after_ip_filter(
        &self,
        route: &CompiledRoute,
        headers: &mut HeaderMap,
        ip: IpAddr,
    ) -> Result<(), Response<ProxyBody>> {
        if let Some(limit) = &route.rate_limit {
            let partition = match &limit.key_by {
                RateLimitKeyBy::Ip => ip.to_string(),
                RateLimitKeyBy::RouteAndIp => format!("{}:{ip}", route.name),
                RateLimitKeyBy::Header(name) => header(headers, name).unwrap_or_default(),
            };
            let mut checks = Vec::new();
            for (count, seconds) in [
                (limit.per_second, 1),
                (limit.per_minute, 60),
                (limit.per_hour, 3600),
                (limit.per_day, 86400),
            ] {
                if let Some(count) = count {
                    let spec =
                        GcraLimit::per(count, Duration::from_secs(seconds)).map_err(|_| {
                            response(StatusCode::SERVICE_UNAVAILABLE, "invalid rate limit")
                        })?;
                    checks.push((format!("{}:{partition}:{seconds}", route.name), spec));
                }
            }
            if let Some(count) = limit.route_limit {
                checks.push((
                    format!("{}:aggregate", route.name),
                    GcraLimit::per_second(count).map_err(|_| {
                        response(StatusCode::SERVICE_UNAVAILABLE, "invalid rate limit")
                    })?,
                ));
            }
            let checks: Vec<_> = checks
                .iter()
                .map(|(key, limit)| (key.as_str(), *limit))
                .collect();
            match self.limiter.attempt_sequential(&checks).await {
                Ok(SequentialDecision::Allowed(_)) => {}
                Ok(SequentialDecision::Incomplete {
                    failed_index,
                    cause: SequentialCause::Denied(error),
                    ..
                }) => {
                    // Preserve the alpha API's best-effort refunds on a later denial.
                    for &(key, limit) in checks[..failed_index].iter().rev() {
                        let _ = self.limiter.give_back(key, limit).await;
                    }
                    let mut res = response(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                    let duration = error.retry_after();
                    let seconds = duration
                        .as_secs()
                        .saturating_add(u64::from(duration.subsec_nanos() > 0))
                        .max(1);
                    insert(res.headers_mut(), "retry-after", &seconds.to_string());
                    return Err(res);
                }
                _ => {
                    return Err(response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "rate limiter unavailable",
                    ));
                }
            }
        }
        if let Some(auth) = &route.jwt_auth {
            // Never allow a caller-provided identity header to survive verification.
            for name in auth.forward_claims_headers.values() {
                headers.remove(name);
            }
            let token = header(headers, "authorization")
                .and_then(|v| v.strip_prefix("Bearer ").map(str::to_owned))
                .ok_or_else(|| response(StatusCode::UNAUTHORIZED, "unauthorized"))?;
            let verifier = JwtVerifier::new_arc(
                route
                    .jwt_auth_arc
                    .clone()
                    .unwrap_or_else(|| Arc::new(auth.clone())),
                self.jwks_cache.clone(),
            );
            let claims = verifier.verify(&token).await.map_err(|err| match err {
                JwtVerifyError::Forbidden(_) => {
                    response(StatusCode::FORBIDDEN, "insufficient scope")
                }
                JwtVerifyError::Unavailable(_) => {
                    response(StatusCode::SERVICE_UNAVAILABLE, "jwks unavailable")
                }
                JwtVerifyError::Unauthorized(_) => {
                    response(StatusCode::UNAUTHORIZED, "unauthorized")
                }
            })?;
            for (claim, name) in &auth.forward_claims_headers {
                if let Some(value) = claims.claim_string(claim) {
                    insert(headers, name, &value);
                }
            }
        }
        Ok(())
    }
}

struct Completion {
    engine: Arc<ProxyEngine>,
    selected: Option<SelectedUpstream>,
    permit: Option<Permit>,
    entry: AccessLogEntry,
    started: Instant,
    wall: SystemTime,
    span: Option<SpanRecord>,
    route: String,
}
impl Drop for Completion {
    fn drop(&mut self) {
        self.entry.timestamp = OffsetDateTime::now_utc();
        self.entry.latency_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        metrics::histogram!("vaelway_http_request_duration_seconds", "route" => self.route.clone(), "service" => self.entry.service.clone().unwrap_or_default(), "method" => self.entry.method.clone()).record(self.started.elapsed().as_secs_f64());
        metrics::counter!("vaelway_http_requests_total", "route" => self.route.clone(), "service" => self.entry.service.clone().unwrap_or_default(), "method" => self.entry.method.clone(), "status" => self.entry.status.to_string()).increment(1);
        if let Some(span) = self.span.take() {
            self.engine.exporter.record_span(
                span.with_times(self.wall, SystemTime::now()).with_status(
                    if self.entry.status >= 500 {
                        SpanStatusCode::Error
                    } else {
                        SpanStatusCode::Ok
                    },
                    None,
                ),
            );
        }
        self.engine.access.log(&self.entry);
        if let (Some(service), Some(selected)) = (&self.entry.service, &self.selected) {
            if self.entry.status >= 500 {
                self.engine.outcomes.record_5xx_or_failure(
                    service,
                    &selected.slot,
                    selected.generation,
                );
            } else {
                self.engine
                    .outcomes
                    .record_success(service, &selected.slot, selected.generation);
            }
        }
        self.selected.take();
        self.permit.take();
    }
}
struct ObservedBody {
    inner: ProxyBody,
    completion: Option<Completion>,
}
impl Body for ObservedBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(bytes) = frame.data_ref()
                    && let Some(completion) = &mut this.completion
                {
                    completion.entry.bytes_sent += bytes.len() as u64;
                }
            }
            Poll::Ready(Some(Err(_))) => {
                if let Some(completion) = &mut this.completion {
                    completion.entry.status = 502;
                    if let Some(selected) = &completion.selected {
                        selected.upstream.record_outcome(false);
                    }
                }
                this.completion.take();
            }
            Poll::Ready(None) => {
                this.completion.take();
            }
            Poll::Pending => {}
        }
        poll
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

fn response_headers(response: &mut Response<ProxyBody>, route: &CompiledRoute, tls: bool) {
    if let Some(security) = &route.security_headers {
        if tls && security.hsts {
            insert(
                response.headers_mut(),
                "strict-transport-security",
                &format!(
                    "max-age={}{}",
                    security.hsts_max_age,
                    if security.hsts_include_subdomains {
                        "; includeSubDomains"
                    } else {
                        ""
                    }
                ),
            );
        }
        for (name, value) in [
            ("x-content-type-options", &security.x_content_type_options),
            ("x-frame-options", &security.x_frame_options),
            ("referrer-policy", &security.referrer_policy),
            ("content-security-policy", &security.content_security_policy),
        ] {
            if let Some(value) = value {
                insert(response.headers_mut(), name, value);
            }
        }
    }
    mutate(response.headers_mut(), &route.response_headers);
}

/// Transport-agnostic per-request context shared by Hyper (H1/H2) and HTTP/3.
#[derive(Clone, Debug)]
pub(crate) struct L7Context {
    /// Direct socket peer.
    pub peer: SocketAddr,
    /// Local destination socket address.
    pub local_dst: SocketAddr,
    /// Listener serving this request.
    pub listener: CompiledListener,
    /// `Alt-Svc` value to advertise (HTTPS TCP responses only; `None` over HTTP/3).
    pub alt_svc: Option<String>,
    /// Protocol label override for access logs (`"HTTP/3"`); derived from the request when `None`.
    pub protocol: Option<String>,
}

fn apply_alt_svc(response: &mut Response<ProxyBody>, alt_svc: Option<&str>) {
    // Never advertise Alt-Svc on a 101 Switching Protocols upgrade.
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    if let Some(value) = alt_svc
        && !response.headers().contains_key("alt-svc")
    {
        insert(response.headers_mut(), "alt-svc", value);
    }
}

/// Hyper (HTTP/1.1 + HTTP/2) entry point: maps `Incoming` to [`ProxyBody`]
/// (preserving the upgrade future) and runs the shared pipeline.
#[expect(
    clippy::large_futures,
    reason = "drives the shared ordered per-request L7 pipeline"
)]
pub(crate) async fn handle(
    engine: Arc<ProxyEngine>,
    mut request: Request<Incoming>,
    peer: SocketAddr,
    local_dst: SocketAddr,
    listener: CompiledListener,
    alt_svc: Option<String>,
) -> Result<Response<ProxyBody>, Infallible> {
    let upgrade = hyper::upgrade::on(&mut request);
    let mut request = request.map(|body| body.map_err(BoxError::from).boxed());
    request.extensions_mut().insert(upgrade);
    let ctx = L7Context {
        peer,
        local_dst,
        listener,
        alt_svc,
        protocol: None,
    };
    handle_proxy_body(engine, ctx, request).await
}

/// Minimal clone carrying only `Accept-Encoding` (all `compress::apply` reads).
fn accept_encoding_only(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for value in headers.get_all(http::header::ACCEPT_ENCODING) {
        out.append(http::header::ACCEPT_ENCODING, value.clone());
    }
    out
}

/// Shared L7 pipeline over [`ProxyBody`], used identically by Hyper and HTTP/3.
#[expect(
    clippy::too_many_lines,
    reason = "ordered per-request pipeline kept together for security ordering review"
)]
pub(crate) async fn handle_proxy_body(
    engine: Arc<ProxyEngine>,
    ctx: L7Context,
    request: Request<ProxyBody>,
) -> Result<Response<ProxyBody>, Infallible> {
    let peer = ctx.peer;
    let local_dst = ctx.local_dst;
    let listener = ctx.listener.clone();
    let generation = engine.active.load_full();
    let router = &generation.router;
    let started = Instant::now();
    let wall = SystemTime::now();
    let method = request.method().clone();
    let host = request.uri().authority().map_or_else(
        || header(request.headers(), "host").unwrap_or_default(),
        ToString::to_string,
    );
    let Ok(path) = strict_request_path(request.uri().path()) else {
        let mut res = response(StatusCode::BAD_REQUEST, "invalid path");
        apply_alt_svc(&mut res, ctx.alt_svc.as_deref());
        return Ok(res);
    };
    let mut headers = request.headers().clone();
    let compress_req_headers = accept_encoding_only(request.headers());
    let ip = forwarded_headers_with_lists(
        &mut headers,
        peer.ip(),
        &router.snapshot.trusted_proxies,
        &router.snapshot.trusted_proxies_lists,
        &engine.ip_lists,
        listener.tls,
        &host,
    );
    let route_host = host
        .parse::<http::uri::Authority>()
        .map_or_else(|_| host.clone(), |a| a.host().to_owned());
    let route = router
        .route(&route_host, &path, &method, request.headers())
        .cloned();
    let snapshot_compression = generation.snapshot.compression.clone();
    let req_origin = crate::cors::extract_origin(request.headers());
    let protocol = ctx
        .protocol
        .clone()
        .unwrap_or_else(|| format!("{:?}", request.version()));
    let mut response = dispatch(
        engine.clone(),
        request,
        peer,
        local_dst,
        listener.clone(),
        generation,
        started,
        wall,
        &protocol,
        ctx.alt_svc.as_deref(),
    )
    .await?;
    let preflight = response
        .extensions_mut()
        .remove::<crate::cors::PreflightRequest>();
    let apply_cors = response.extensions_mut().remove::<ApplyCors>().is_some();
    let already_recorded = response.extensions_mut().remove::<Recorded>().is_some();
    let mut alt_svc_applied = response
        .extensions_mut()
        .remove::<AltSvcApplied>()
        .is_some();
    if !already_recorded && let Some(route) = &route {
        // Step 4k: dynamic compression after target dispatch/hop stripping,
        // before response headers, CORS, and the wire-counting ObservedBody.
        // (The upstream-service path in `dispatch_post_cors` compresses its
        // own recorded response before its ObservedBody wrap.)
        let compression = route.compression.as_ref().or(snapshot_compression.as_ref());
        crate::compress::apply(&mut response, &method, &compress_req_headers, compression);
        // Apply Alt-Svc before route response_headers so a configured
        // `response_headers.remove = ["alt-svc"]` can strip it cleanly.
        apply_alt_svc(&mut response, ctx.alt_svc.as_deref());
        alt_svc_applied = true;
        response_headers(&mut response, route, listener.tls);
    }
    if let Some(route) = &route
        && let Some(cors) = route.cors.as_ref().filter(|c| c.enabled)
    {
        if let Some(preflight) = preflight {
            crate::cors::apply_preflight_headers(response.headers_mut(), cors, &preflight);
        } else if apply_cors {
            crate::cors::apply_response_headers(
                response.headers_mut(),
                cors,
                req_origin.as_deref(),
            );
        }
    }
    if already_recorded {
        // Upstream paths apply Alt-Svc before their own response_headers
        // (see AltSvcApplied); recorded error paths that never did still
        // advertise it here. Paths that applied it must not re-add a
        // header the route deliberately removed.
        if !alt_svc_applied {
            apply_alt_svc(&mut response, ctx.alt_svc.as_deref());
        }
        return Ok(response);
    }
    if !alt_svc_applied {
        apply_alt_svc(&mut response, ctx.alt_svc.as_deref());
    }
    let trace = TraceContext::from_headers(
        header(&headers, "traceparent").as_deref(),
        header(&headers, "tracestate").as_deref(),
        None,
    )
    .ok();
    let span = trace
        .as_ref()
        .filter(|t| engine.exporter.should_sample(&t.trace_id))
        .map(|t| {
            SpanRecord::from_context(
                t,
                format!(
                    "{method} {}",
                    route.as_ref().map_or("unmatched", |r| r.name.as_str())
                ),
                SpanKind::Server,
            )
        });
    let completion = build_access_completion(
        engine, &headers, ip, &method, host, path, protocol, &response, route, trace, span,
        started, wall,
    );
    Ok(response.map(|inner| {
        ObservedBody {
            inner,
            completion: Some(completion),
        }
        .boxed()
    }))
}

fn check_route_ip_filter(
    route: &CompiledRoute,
    ip: IpAddr,
    ip_lists: &IpListRegistry,
) -> Result<(), Response<ProxyBody>> {
    if let Some(filter) = &route.ip_filter
        && let Some(list) = ip_lists.matches_filter(filter, ip)
    {
        metrics::counter!(
            "vaelway_ip_filter_denied_total",
            "scope" => "route",
            "list" => list
        )
        .increment(1);
        return Err(response(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_access_completion(
    engine: Arc<ProxyEngine>,
    headers: &HeaderMap,
    ip: IpAddr,
    method: &Method,
    host: String,
    path: String,
    protocol: String,
    response: &Response<ProxyBody>,
    route: Option<CompiledRoute>,
    trace: Option<TraceContext>,
    span: Option<SpanRecord>,
    started: Instant,
    wall: SystemTime,
) -> Completion {
    Completion {
        engine,
        selected: None,
        permit: None,
        started,
        wall,
        span,
        route: route
            .as_ref()
            .map_or_else(|| "unmatched".into(), |r| r.name.clone()),
        entry: AccessLogEntry {
            timestamp: OffsetDateTime::now_utc(),
            client_ip: ip.to_string(),
            method: method.to_string(),
            host,
            path,
            status: response.status().as_u16(),
            bytes_sent: 0,
            latency_ms: 0.0,
            service: route.and_then(|r| (!r.service.is_empty()).then_some(r.service)),
            slot: None,
            upstream: None,
            trace_id: trace.map(|t| t.trace_id),
            tls_version: None,
            user_agent: header(headers, "user-agent"),
            protocol,
        },
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered per-request pipeline kept together for security ordering review"
)]
#[allow(clippy::too_many_arguments)]
async fn dispatch(
    engine: Arc<ProxyEngine>,
    mut request: Request<ProxyBody>,
    peer: SocketAddr,
    local_dst: SocketAddr,
    listener: CompiledListener,
    generation: Arc<ActiveGeneration>,
    started: Instant,
    wall: SystemTime,
    protocol: &str,
    alt_svc: Option<&str>,
) -> Result<Response<ProxyBody>, Infallible> {
    let router = &generation.router;
    let snapshot = &generation.snapshot;
    let tls = listener.tls;
    let host = request.uri().authority().map_or_else(
        || header(request.headers(), "host").unwrap_or_default(),
        ToString::to_string,
    );
    let Ok(authority) = host.parse::<http::uri::Authority>() else {
        return Ok(response(StatusCode::BAD_REQUEST, "invalid host"));
    };
    if host.contains('@') {
        return Ok(response(StatusCode::BAD_REQUEST, "invalid host"));
    }
    let Ok(path) = strict_request_path(request.uri().path()) else {
        return Ok(response(StatusCode::BAD_REQUEST, "invalid path"));
    };
    if !valid_framing(request.headers()) {
        return Ok(response(StatusCode::BAD_REQUEST, "ambiguous framing"));
    }
    if request.method() == Method::GET
        && let Some(token) = request
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
        && let Some(key) = engine.acme.get_http01_key_authorization(token)
    {
        let mut res = Response::new(full(key));
        insert(
            res.headers_mut(),
            "content-type",
            "application/octet-stream",
        );
        return Ok(res);
    }
    if snapshot.ip_filter_use_forwarded_ip
        && let Some(filter) = &snapshot.global_ip_filter
    {
        let (client_ip, _) = resolve_client_ip(
            request.headers(),
            peer.ip(),
            &snapshot.trusted_proxies,
            &snapshot.trusted_proxies_lists,
            &engine.ip_lists,
        );
        if let Some(list) = engine.ip_lists.matches_filter(filter, client_ip) {
            metrics::counter!(
                "vaelway_ip_filter_denied_total",
                "scope" => "global",
                "list" => list
            )
            .increment(1);
            return Ok(response(StatusCode::FORBIDDEN, "forbidden"));
        }
    }
    if !tls && let Some(port) = listener.redirect_https_port {
        if !snapshot.config.routes.values().any(|route| {
            route.hosts.is_empty()
                || route
                    .hosts
                    .iter()
                    .any(|pattern| host_matches_pattern(authority.host(), pattern))
        }) {
            return Ok(response(StatusCode::BAD_REQUEST, "unknown host"));
        }
        let target = format!(
            "https://{}{}{}",
            authority.host(),
            if port == 443 {
                String::new()
            } else {
                format!(":{port}")
            },
            request
                .uri()
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str)
        );
        let mut res = response(StatusCode::PERMANENT_REDIRECT, "");
        insert(res.headers_mut(), "location", &target);
        return Ok(res);
    }
    let route_host = authority.host();
    let Some(route) = router
        .route(route_host, &path, request.method(), request.headers())
        .cloned()
    else {
        return Ok(response(StatusCode::NOT_FOUND, "not found"));
    };
    let upgrade_requested = request.headers().contains_key("upgrade");
    let upgrade = route.websocket && valid_websocket(request.headers());
    if route.websocket && upgrade_requested && !upgrade {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            "invalid websocket upgrade",
        ));
    }
    let content_length =
        header(request.headers(), "content-length").and_then(|v| v.parse::<u64>().ok());
    // Strip caller-controlled connection tokens before injecting trusted metadata.
    // Protected input headers remain available to routing/authentication.
    let mut protected: Vec<HeaderName> = [
        "host",
        "authorization",
        "cookie",
        "origin",
        "access-control-request-method",
        "access-control-request-headers",
        "access-control-request-private-network",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-prefix",
        "x-api-key",
        "sec-websocket-key",
        "sec-websocket-version",
    ]
    .into_iter()
    .map(HeaderName::from_static)
    .collect();
    protected.extend(
        route
            .request_headers
            .set
            .keys()
            .filter_map(|name| name.parse().ok()),
    );
    if let Some(auth) = &route.jwt_auth {
        protected.extend(
            auth.forward_claims_headers
                .values()
                .filter_map(|name| name.parse().ok()),
        );
    }
    if let Some(oidc) = &route.oidc {
        protected.extend(
            oidc.forward_claims_headers
                .values()
                .filter_map(|name| name.parse().ok()),
        );
    }
    hop_headers(request.headers_mut(), upgrade, &protected);
    request.headers_mut().remove("expect");
    // Capture trusted X-Forwarded-Proto before forwarded rewriting overwrites it.
    let forwarded_proto_https = header(request.headers(), "x-forwarded-proto")
        .is_some_and(|v| v.eq_ignore_ascii_case("https"))
        && is_trusted_hop(
            normalize_ip(peer.ip()),
            &snapshot.trusted_proxies,
            &snapshot.trusted_proxies_lists,
            &engine.ip_lists,
        );
    let ip = forwarded_headers_with_lists(
        request.headers_mut(),
        peer.ip(),
        &snapshot.trusted_proxies,
        &snapshot.trusted_proxies_lists,
        &engine.ip_lists,
        tls,
        &host,
    );
    insert(
        request.headers_mut(),
        "x-forwarded-port",
        &authority
            .port_u16()
            .unwrap_or(listener.bind.port())
            .to_string(),
    );
    request.headers_mut().remove("x-forwarded-prefix");
    if let Some(prefix) = route.rewrite.as_ref().and_then(|r| r.strip_prefix.as_ref())
        && (path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/')))
    {
        insert(request.headers_mut(), "x-forwarded-prefix", prefix);
    }
    if let Err(res) = check_route_ip_filter(&route, normalize_ip(ip), &engine.ip_lists) {
        return Ok(res);
    }
    if route.cors.as_ref().is_some_and(|c| c.enabled)
        && let Some(preflight) = crate::cors::extract_preflight(request.method(), request.headers())
    {
        let mut res = response(StatusCode::NO_CONTENT, "");
        res.extensions_mut().insert(preflight);
        return Ok(res);
    }
    let mut res = dispatch_post_cors(
        engine,
        request,
        peer,
        local_dst,
        listener,
        generation,
        &route,
        host,
        path,
        ip,
        upgrade,
        content_length,
        started,
        wall,
        protocol,
        alt_svc,
        forwarded_proto_https,
    )
    .await?;
    res.extensions_mut().insert(ApplyCors);
    Ok(res)
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered per-request pipeline kept together for security ordering review"
)]
#[allow(clippy::too_many_arguments)]
async fn dispatch_post_cors(
    engine: Arc<ProxyEngine>,
    mut request: Request<ProxyBody>,
    peer: SocketAddr,
    local_dst: SocketAddr,
    listener: CompiledListener,
    generation: Arc<ActiveGeneration>,
    route: &CompiledRoute,
    host: String,
    path: String,
    ip: IpAddr,
    upgrade: bool,
    content_length: Option<u64>,
    started: Instant,
    wall: SystemTime,
    protocol: &str,
    alt_svc: Option<&str>,
    forwarded_proto_https: bool,
) -> Result<Response<ProxyBody>, Infallible> {
    let snapshot = &generation.snapshot;
    let tls = listener.tls;
    if let Err(res) = engine
        .middleware
        .security_after_ip_filter(route, request.headers_mut(), normalize_ip(ip))
        .await
    {
        return Ok(res);
    }
    // Step 4i: OIDC (after jwt_auth inside security_after_ip_filter, before forward_auth).
    let cookie_secure = tls
        || route
            .oidc
            .as_ref()
            .is_some_and(|c| c.redirect_url.starts_with("https://"))
        || forwarded_proto_https;
    if route.oidc.as_ref().is_some_and(|c| c.enabled)
        && let Some(res) = oidc_step(
            &engine.middleware,
            route,
            &mut request,
            &path,
            cookie_secure,
        )
        .await
    {
        return Ok(res);
    }
    if let Some(auth) = &route.forward_auth
        && let Err(res) =
            forward_auth(&engine.middleware, auth, &mut request, snapshot.generation).await
    {
        return Ok(res);
    }
    if let Some(config) = &route.respond {
        let mut res = Response::new(full(config.body.clone()));
        *res.status_mut() = StatusCode::from_u16(config.status).expect("validated status");
        for (name, value) in &config.headers {
            insert(res.headers_mut(), name, value);
        }
        if let Some(value) = &config.content_type {
            insert(res.headers_mut(), "content-type", value);
        }
        return Ok(res);
    }
    if let Some(config) = &route.redirect {
        let mut res = response(
            StatusCode::from_u16(config.status).expect("validated status"),
            "",
        );
        insert(res.headers_mut(), "location", &config.to);
        return Ok(res);
    }
    if let Some(config) = &route.file_server {
        let Ok(rewritten) = rewrite(route, &path) else {
            return Ok(response(StatusCode::BAD_REQUEST, "invalid rewritten path"));
        };
        return Ok(crate::static_files::serve(
            config,
            request.method(),
            request.headers(),
            &rewritten,
        )
        .await);
    }
    let Some(service) = snapshot.services.get(&route.service) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            "service unavailable",
        ));
    };
    if route.max_body_bytes != 0 && content_length.is_some_and(|n| n > route.max_body_bytes) {
        return Ok(response(StatusCode::PAYLOAD_TOO_LARGE, "body too large"));
    }
    let Ok(permit) = generation
        .health
        .acquire_bulkhead(&service.name, service.request_timeout)
        .await
    else {
        return Ok(response(StatusCode::SERVICE_UNAVAILABLE, "service busy"));
    };
    let downstream_upgrade = upgrade
        .then(|| {
            request
                .extensions_mut()
                .remove::<hyper::upgrade::OnUpgrade>()
        })
        .flatten();
    let trace = TraceContext::from_headers(
        header(request.headers(), "traceparent").as_deref(),
        header(request.headers(), "tracestate").as_deref(),
        Some(snapshot.config.observability.otel.service_name.clone()),
    )
    .ok();
    let span = trace
        .as_ref()
        .filter(|t| engine.exporter.should_sample(&t.trace_id))
        .map(|t| {
            SpanRecord::from_context(
                t,
                format!("{} {}", request.method(), route.name),
                SpanKind::Server,
            )
        });
    if let Some(trace) = &trace {
        insert(
            request.headers_mut(),
            "traceparent",
            &trace.to_traceparent(),
        );
        if let Some(state) = &trace.trace_state {
            insert(request.headers_mut(), "tracestate", state);
        }
    }
    let mut completion = Completion {
        engine: engine.clone(),
        selected: None,
        permit,
        entry: AccessLogEntry {
            timestamp: OffsetDateTime::now_utc(),
            client_ip: ip.to_string(),
            method: request.method().to_string(),
            host: host.clone(),
            path: path.clone(),
            status: 502,
            bytes_sent: 0,
            latency_ms: 0.0,
            service: Some(service.name.clone()),
            slot: None,
            upstream: None,
            trace_id: trace.map(|t| t.trace_id),
            tls_version: None,
            user_agent: header(request.headers(), "user-agent"),
            protocol: protocol.to_owned(),
        },
        started,
        wall,
        span,
        route: route.name.clone(),
    };
    let Ok(rewritten) = rewrite(route, &path) else {
        return Ok(response(StatusCode::BAD_REQUEST, "invalid rewritten path"));
    };
    let rewritten = request
        .uri()
        .query()
        .map_or_else(|| rewritten.clone(), |q| format!("{rewritten}?{q}"));
    mutate(request.headers_mut(), &route.request_headers);
    let mut retry = route
        .retry
        .as_ref()
        .filter(|_| !upgrade && may_retry_method(request.method(), true));
    let exceeded = Arc::new(AtomicBool::new(false));
    let compress_method = request.method().clone();
    let compress_req_headers = accept_encoding_only(request.headers());
    let (mut parts, body) = request.into_parts();
    let body = LimitedIncoming {
        body: if route.max_body_bytes == 0 {
            body
        } else {
            Limited::new(
                body,
                usize::try_from(route.max_body_bytes).unwrap_or(usize::MAX),
            )
            .boxed()
        },
        exceeded: exceeded.clone(),
    };
    // Only retryable requests are buffered. All other requests and all responses stream frames.
    let cap = retry.map(|r| {
        usize::try_from(
            r.max_buffered_body_bytes
                .0
                .min(if route.max_body_bytes == 0 {
                    u64::MAX
                } else {
                    route.max_body_bytes
                }),
        )
        .unwrap_or(usize::MAX)
    });
    let Ok((buffered, mut streaming)) = prepare_body(body, cap).await else {
        completion.entry.status = 413;
        return Ok(recorded(response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body too large",
        )));
    };
    if buffered.is_none() {
        retry = None;
    }
    // Step 4j: traffic mirroring. Never blocks or fails the primary request:
    // sampling + a non-blocking permit happen before any mirror bytes are
    // buffered; WebSocket upgrades are never mirrored.
    if !upgrade
        && let Some(mirror_cfg) = route.mirror.as_ref()
        && let Some(permit) = generation.mirrors.try_acquire_permit(route)
    {
        let mirror_cfg = mirror_cfg.clone();
        let ctx = crate::mirror::MirrorContext::new(
            generation.clone(),
            mirror_cfg.clone(),
            parts.method.clone(),
            rewritten.clone(),
            crate::mirror::sanitized_headers(&parts.headers, &mirror_cfg.strip_headers),
            host.clone(),
            normalize_ip(ip),
            (peer, local_dst),
        );
        let max = mirror_cfg.max_body_bytes.as_u64();
        if max == 0 {
            crate::mirror::spawn_mirror(ctx, Bytes::new(), permit);
        } else if let Some((bytes, _trailers)) = &buffered {
            if bytes.len() as u64 <= max {
                crate::mirror::spawn_mirror(ctx, bytes.clone(), permit);
            } else {
                metrics::counter!(
                    "vaelway_mirror_dropped_total",
                    "service" => mirror_cfg.service.clone(),
                    "reason" => "body_too_large"
                )
                .increment(1);
            }
        } else if let Some(stream_body) = streaming.take() {
            streaming = Some(
                crate::mirror::MirrorTeeBody::new(
                    stream_body,
                    ctx,
                    permit,
                    usize::try_from(max).unwrap_or(usize::MAX),
                )
                .boxed(),
            );
        }
    }
    let streaming = Mutex::new(streaming);
    let attempts = retry.map_or(1, |r| r.max_attempts);
    let policy = RetryPolicy::new(
        attempts,
        Delay::decorrelated_jitter(
            retry.map_or(Duration::ZERO, |r| r.base_delay.0),
            retry.map_or(Duration::ZERO, |r| r.max_delay.0),
        ),
    )
    .expect("validated retry count")
    .with_budget(retry.map_or(service.request_timeout, |r| r.budget.0));
    // When retries are disabled the single attempt moves `parts.headers`
    // directly instead of cloning it; otherwise the holder stays empty and
    // each attempt clones from `parts.headers` as before.
    let moved_headers = Mutex::new(if retry.is_some() {
        None
    } else {
        Some(std::mem::take(&mut parts.headers))
    });
    let selected_final = Mutex::new(None);
    let retry_delay = Mutex::new(None);
    let result = policy.run_async(|| {
        // `parts.headers` is empty when retry is disabled (moved above), so
        // select against the moved holder in that case; otherwise selection
        // sees `parts.headers` exactly as before (post-hop-header stripping).
        let selected = {
            let moved = moved_headers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let headers = moved.as_ref().unwrap_or(&parts.headers);
            generation.health.select_slot_and_upstream(service, headers, ip)
        };
        let body = buffered.as_ref().map_or_else(
            || streaming.lock().unwrap_or_else(PoisonError::into_inner).take().unwrap_or_else(|| full("")),
            |(bytes, trailers)| {
                let frames = std::iter::once(Ok::<_, BoxError>(Frame::data(bytes.clone())))
                    .chain(trailers.clone().map(|h| Ok(Frame::trailers(h))));
                http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed()
            },
        );
        let mut req = Request::new(body);
        *req.method_mut() = parts.method.clone();
        *req.headers_mut() = moved_headers.lock().unwrap_or_else(PoisonError::into_inner).take().unwrap_or_else(|| parts.headers.clone());
        let selected_final = &selected_final;
        let rewritten = &rewritten;
        let host = &host;
        let clients = &generation.clients;
        async move {
            let selected = selected.ok_or(AttemptError::Unavailable)?;
            let address = &selected.upstream.target.address;
            let scheme = upstream_scheme(service);
            *req.uri_mut() = format!("{scheme}://{address}{rewritten}").parse().map_err(|e| AttemptError::Transport(io_error(e).to_string()))?;
            let upstream_host = service.upstream_host.as_deref().unwrap_or(if service.preserve_host { host } else { address });
            if matches!(service.protocol, UpstreamProtocol::Http1 | UpstreamProtocol::Https) {
                insert(req.headers_mut(), "host", upstream_host);
            }
            *req.version_mut() = if matches!(service.protocol, UpstreamProtocol::H2c | UpstreamProtocol::Grpc) { Version::HTTP_2 } else { Version::HTTP_11 };
            let timeout = route.timeouts.as_ref().and_then(|t| t.request).map_or(service.request_timeout, |t| t.0);
            let result = tokio::time::timeout(timeout, clients.send(service, address, req, (peer, local_dst))).await;
            match result {
                Ok(Ok(res)) => {
                    let success = !res.status().is_server_error();
                    selected.upstream.record_outcome(success);
                    metrics::counter!("vaelway_upstream_requests_total", "service" => service.name.clone(), "slot" => selected.slot.clone(), "upstream" => address.clone(), "status" => res.status().as_u16().to_string()).increment(1);
                    let retryable = retry.is_some_and(|r| r.retry_on_status) && retry_status(res.status());
                    let delay = retry.and_then(|r| retry_after(res.headers().get("retry-after"), SystemTime::now(), r.max_delay.0));
                    *selected_final.lock().unwrap_or_else(PoisonError::into_inner) = Some(selected);
                    if retryable { Err(AttemptError::Status(res, delay)) } else { Ok(res) }
                }
                other => {
                    let timed_out = match &other {
                        Err(_) => true,
                        Ok(Err(error)) => is_timeout(error.as_ref()),
                        Ok(Ok(_)) => false,
                    };
                    selected.upstream.record_outcome(false);
                    metrics::counter!("vaelway_upstream_errors_total", "service" => service.name.clone(), "upstream" => address.clone(), "kind" => "transport").increment(1);
                    *selected_final.lock().unwrap_or_else(PoisonError::into_inner) = Some(selected);
                    if timed_out { Err(AttemptError::Timeout) } else { Err(AttemptError::Transport(format!("{other:?}"))) }
                }
            }
        }
    }, |error| {
        if let AttemptError::Status(_, delay) = error {
            *retry_delay.lock().unwrap_or_else(PoisonError::into_inner) = *delay;
        }
        true
    }, || {
        u64::try_from(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()).unwrap_or(u64::MAX)
    }, |delay| {
        let advised = retry_delay.lock().unwrap_or_else(PoisonError::into_inner).take();
        tokio::time::sleep(advised.map_or(delay, |advised| advised.max(delay)))
    }).await;
    completion.selected = selected_final
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(selected) = &completion.selected {
        completion.entry.slot = Some(selected.slot.clone());
        completion.entry.upstream = Some(selected.upstream.target.address.clone());
    }
    let mut res = match result {
        Ok(res) | Err(AttemptError::Status(res, _)) => res,
        Err(AttemptError::Timeout) => {
            completion.entry.status = 504;
            return Ok(recorded(response(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream timeout",
            )));
        }
        Err(AttemptError::Unavailable) => {
            completion.entry.status = 503;
            return Ok(recorded(response(
                StatusCode::SERVICE_UNAVAILABLE,
                "no healthy upstream",
            )));
        }
        Err(AttemptError::Transport(error)) => {
            tracing::debug!(%error, "upstream request failed");
            let status = if exceeded.load(Ordering::Relaxed) {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_GATEWAY
            };
            completion.entry.status = status.as_u16();
            return Ok(recorded(response(status, "upstream request failed")));
        }
    };
    completion.entry.status = res.status().as_u16();
    if res.status() == StatusCode::SWITCHING_PROTOCOLS
        && (!upgrade
            || !header(res.headers(), "upgrade")
                .is_some_and(|value| value.eq_ignore_ascii_case("websocket")))
    {
        return Ok(response(StatusCode::BAD_GATEWAY, "unsolicited upgrade"));
    }
    if res.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(downstream) = downstream_upgrade
    {
        let upstream = hyper::upgrade::on(&mut res);
        let idle = route
            .timeouts
            .as_ref()
            .and_then(|t| t.idle)
            .map_or(listener.idle_timeout, |t| t.0);
        engine.spawn_tunnel(listener.drain_timeout, async move {
            if let (Ok(client), Ok(server)) = tokio::join!(downstream, upstream) {
                let _ = tokio::io::copy_bidirectional(
                    &mut crate::l4::IdleStream::new(TokioIo::new(client), idle),
                    &mut crate::l4::IdleStream::new(TokioIo::new(server), idle),
                )
                .await;
            }
            drop(completion);
        });
        let mut res = res.map(|body| body.map_err(BoxError::from).boxed());
        // Alt-Svc before response_headers (apply_alt_svc skips 101).
        apply_alt_svc(&mut res, alt_svc);
        res.extensions_mut().insert(AltSvcApplied);
        response_headers(&mut res, route, tls);
        return Ok(recorded(res));
    }
    hop_headers(res.headers_mut(), false, &[]);
    let mut res = res.map(|body| body.map_err(BoxError::from).boxed());
    // Step 4k: compress before response headers / ObservedBody so the
    // completion log counts actual compressed wire bytes.
    let compression = route.compression.as_ref().or(snapshot.compression.as_ref());
    crate::compress::apply(
        &mut res,
        &compress_method,
        &compress_req_headers,
        compression,
    );
    // Apply Alt-Svc before response_headers so `remove = ["alt-svc"]` works.
    apply_alt_svc(&mut res, alt_svc);
    res.extensions_mut().insert(AltSvcApplied);
    response_headers(&mut res, route, tls);
    let res = res.map(|inner| {
        ObservedBody {
            inner,
            completion: Some(completion),
        }
        .boxed()
    });
    Ok(recorded(res))
}

fn is_timeout(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
            || error
                .downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_timeout)
            || error.is::<tokio::time::error::Elapsed>()
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

fn oidc_redirect_path(redirect_url: &str) -> String {
    let Some(rest) = redirect_url.split_once("://").map(|(_, r)| r) else {
        return String::new();
    };
    let Some(start) = rest.find('/') else {
        return String::new();
    };
    rest[start..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all("cookie").iter().find_map(|value| {
        value
            .to_str()
            .ok()
            .and_then(|raw| vaelway_tls::oidc::parse_cookie_value(raw, name))
    })
}

fn append_set_cookie(res: &mut Response<ProxyBody>, value: &str) {
    if let Ok(value) = HeaderValue::try_from(value) {
        res.headers_mut().append("set-cookie", value);
    }
}

fn oidc_redirect(location: &str) -> Response<ProxyBody> {
    let mut res = response(StatusCode::FOUND, "");
    insert(res.headers_mut(), "location", location);
    res
}

/// Hostname (no port, case-insensitive) from an authority/Host value.
fn hostname_of(authority: &str) -> String {
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).to_ascii_lowercase()
    } else {
        host.split(':').next().unwrap_or(host).to_ascii_lowercase()
    }
}

fn request_hostname(request: &Request<ProxyBody>) -> String {
    if let Some(host) = request.uri().host() {
        return host.to_ascii_lowercase();
    }
    header(request.headers(), "host").map_or_default(|h| hostname_of(&h))
}

fn redirect_hostname(redirect_url: &str) -> String {
    let Some((_, rest)) = redirect_url.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    hostname_of(authority)
}

fn oidc_accepts_browser_redirect(request: &Request<ProxyBody>) -> bool {
    if !matches!(request.method(), &Method::GET | &Method::HEAD) {
        return false;
    }
    let has_bearer = header(request.headers(), "authorization")
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("bearer "));
    if has_bearer {
        return false;
    }
    match header(request.headers(), "accept") {
        None => true,
        Some(accept) => {
            let accept = accept.to_ascii_lowercase();
            accept.contains("text/html") || accept.contains("*/*")
        }
    }
}

/// Step 4i: OIDC Authorization Code + PKCE for a route. Returns `Some(response)`
/// to short-circuit (login redirect, callback, 401/403) or `None` to proceed.
#[expect(
    clippy::too_many_lines,
    reason = "ordered OIDC steps: callback, session, login redirect"
)]
async fn oidc_step(
    middleware: &Middleware,
    route: &CompiledRoute,
    request: &mut Request<ProxyBody>,
    path: &str,
    cookie_secure: bool,
) -> Option<Response<ProxyBody>> {
    let config = route.oidc.as_ref().filter(|c| c.enabled)?;
    // Unconditionally strip spoofable forwarded identity headers first.
    for name in config.forward_claims_headers.values() {
        request.headers_mut().remove(name.as_str());
    }
    let client = &middleware.oidc;
    let callback_path = oidc_redirect_path(&config.redirect_url);
    if request.method() == Method::GET && !callback_path.is_empty() && path == callback_path {
        let query = request.uri().query().map(str::to_owned);
        // Scope callback interception to the configured redirect host.
        let expected_host = redirect_hostname(&config.redirect_url);
        if !expected_host.is_empty() && request_hostname(request) != expected_host {
            return Some(response(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        let code =
            vaelway_tls::oidc::parse_query_param(query.as_deref(), "code").unwrap_or_default();
        let state =
            vaelway_tls::oidc::parse_query_param(query.as_deref(), "state").unwrap_or_default();
        let tx_name = vaelway_tls::oidc::cookie_name_for(config, "tx");
        let Some(tx_value) = cookie_value(request.headers(), &tx_name) else {
            return Some(response(StatusCode::UNAUTHORIZED, "unauthorized"));
        };
        return Some(
            match client
                .complete_callback(config, &tx_value, &code, &state)
                .await
            {
                Ok(outcome) => {
                    let max_age = u64::try_from((outcome.session.exp - outcome.session.iat).max(0))
                        .unwrap_or(0);
                    let mut res = oidc_redirect(&outcome.return_to);
                    append_set_cookie(
                        &mut res,
                        &client.build_set_cookie_header(
                            config,
                            "session",
                            &outcome.session_cookie_value,
                            cookie_secure,
                            max_age,
                        ),
                    );
                    append_set_cookie(
                        &mut res,
                        &client.build_clear_cookie_header(config, "tx", cookie_secure),
                    );
                    res
                }
                Err(OidcError::Forbidden(_)) => response(StatusCode::FORBIDDEN, "forbidden"),
                Err(OidcError::Unavailable(_)) => response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "identity provider unavailable",
                ),
                Err(OidcError::Unauthorized(_)) => {
                    response(StatusCode::UNAUTHORIZED, "unauthorized")
                }
            },
        );
    }
    if let Some(cookie) = cookie_value(request.headers(), &config.cookie_name.clone()) {
        match client.verify_session_cookie(config, &cookie) {
            Err(OidcError::Forbidden(_)) => {
                return Some(response(StatusCode::FORBIDDEN, "forbidden"));
            }
            Ok(session) => {
                for (claim, header_name) in &config.forward_claims_headers {
                    let value = if claim == "sub" {
                        Some(session.sub.clone())
                    } else {
                        session.claims.get(claim).cloned()
                    };
                    if let Some(value) = value
                        && !value.contains(['\r', '\n'])
                    {
                        insert(request.headers_mut(), header_name, &value);
                    }
                }
                return None;
            }
            Err(_) => {}
        }
    }
    if config.unauthenticated_action == vaelway_core::config::OidcUnauthAction::Redirect
        && oidc_accepts_browser_redirect(request)
    {
        let return_to = match request.uri().query() {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        };
        return Some(match client.start_login(config, &return_to).await {
            Ok(start) => {
                let mut res = oidc_redirect(&start.authorization_url);
                append_set_cookie(
                    &mut res,
                    &client.build_set_cookie_header(
                        config,
                        "tx",
                        &start.tx_cookie_value,
                        cookie_secure,
                        u64::try_from(vaelway_tls::oidc::TX_TTL_SECS).unwrap_or(300),
                    ),
                );
                res
            }
            Err(OidcError::Forbidden(_)) => response(StatusCode::FORBIDDEN, "forbidden"),
            Err(_) => response(
                StatusCode::SERVICE_UNAVAILABLE,
                "identity provider unavailable",
            ),
        });
    }
    Some(response(StatusCode::UNAUTHORIZED, "unauthorized"))
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered authentication trust boundary"
)]
async fn forward_auth(
    middleware: &Middleware,
    config: &vaelway_core::config::ForwardAuthConfig,
    request: &mut Request<ProxyBody>,
    generation: u64,
) -> Result<(), Response<ProxyBody>> {
    for name in &config.copy_headers {
        request.headers_mut().remove(name);
    }
    let result = tokio::time::timeout(config.timeout.0, async {
        let uri: Uri = config.url.parse()?;
        let authority = uri.authority().ok_or("missing auth authority")?;
        let mut cfg = vaelway_core::VaelwayConfig::default();
        cfg.services.insert(
            format!("forward-auth:{}", config.url),
            vaelway_core::config::ServiceConfig {
                protocol: if uri.scheme_str() == Some("https") {
                    UpstreamProtocol::Https
                } else {
                    UpstreamProtocol::Http1
                },
                upstreams: vec![vaelway_core::config::UpstreamConfig {
                    address: authority.to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let snapshot = RuntimeSnapshot::compile("auth", 0, cfg, &BTreeMap::new())?;
        let mut auth = Request::new(full(""));
        *auth.uri_mut() = uri.clone();
        for name in &config.pass_headers {
            for value in request.headers().get_all(name) {
                auth.headers_mut()
                    .append(HeaderName::try_from(name.as_str())?, value.clone());
            }
        }
        for name in [
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-forwarded-port",
        ] {
            if let Some(value) = request.headers().get(name) {
                auth.headers_mut()
                    .insert(HeaderName::from_static(name), value.clone());
            }
        }
        insert(
            auth.headers_mut(),
            "x-forwarded-method",
            request.method().as_str(),
        );
        let original = request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        insert(auth.headers_mut(), "x-forwarded-uri", original);
        insert(auth.headers_mut(), "x-original-uri", original);
        insert(auth.headers_mut(), "host", authority.as_str());
        middleware
            .send(
                &snapshot.services[&format!("forward-auth:{}", config.url)],
                authority.as_str(),
                auth,
                generation,
            )
            .await
    })
    .await;
    match result {
        Ok(Ok(res)) if res.status().is_success() => {
            for name in &config.copy_headers {
                for value in res.headers().get_all(name) {
                    if let Ok(name) = HeaderName::try_from(name.as_str()) {
                        request.headers_mut().append(name, value.clone());
                    }
                }
            }
            Ok(())
        }
        Ok(Ok(res)) => {
            let status = res.status();
            let mut headers = HeaderMap::new();
            for name in [
                "location",
                "www-authenticate",
                "set-cookie",
                "content-type",
                "cache-control",
            ] {
                for value in res.headers().get_all(name) {
                    headers.append(HeaderName::from_static(name), value.clone());
                }
            }
            let mut denied = Response::new(res.into_body().map_err(BoxError::from).boxed());
            *denied.status_mut() = status;
            *denied.headers_mut() = headers;
            Err(denied)
        }
        _ if config.on_error == vaelway_core::config::ForwardAuthOnError::Allow => {
            tracing::warn!(
                "forward-auth unavailable; explicitly allowing request without identity"
            );
            Ok(())
        }
        _ => Err(response(
            StatusCode::SERVICE_UNAVAILABLE,
            "authentication unavailable",
        )),
    }
}

fn strict_request_path(path: &str) -> Result<String, ()> {
    let normalized = normalize_http_path_strict(path).map_err(|_| ())?;
    for segment in path.split('/') {
        let decoded = segment
            .to_ascii_lowercase()
            .replace("%2e", ".")
            .replace("%3b", ";");
        if let Some((dots, _)) = decoded.split_once(';')
            && matches!(dots, "." | "..")
        {
            return Err(());
        }
    }
    Ok(normalized)
}

#[derive(Debug)]
enum AttemptError {
    Timeout,
    Unavailable,
    Status(Response<Incoming>, Option<Duration>),
    Transport(String),
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn mapped_ipv6_trusted_peer_and_client_are_normalized_before_cidr_checks() {
        let mut headers = HeaderMap::new();
        insert(&mut headers, "x-forwarded-for", "::ffff:192.0.2.10");
        let client = forwarded_headers(
            &mut headers,
            "::ffff:127.0.0.1".parse().unwrap(),
            &["127.0.0.0/8".parse().unwrap()],
            true,
            "example.com",
        );
        assert_eq!(client, "192.0.2.10".parse::<IpAddr>().unwrap());
        assert!(("192.0.2.0/24".parse::<ipnet::IpNet>().unwrap()).contains(&client));
    }

    #[test]
    fn detach_header_values_preserves_bytes_and_sensitivity() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "date",
            HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
        );
        let mut secret = HeaderValue::from_static("hunter2");
        secret.set_sensitive(true);
        headers.insert("x-secret", secret);
        headers.append("x-multi", HeaderValue::from_static("a"));
        headers.append("x-multi", HeaderValue::from_static("b"));
        detach_header_values(&mut headers);
        assert_eq!(headers["date"], "Mon, 01 Jan 2024 00:00:00 GMT");
        assert_eq!(headers["x-secret"], "hunter2");
        assert!(headers["x-secret"].is_sensitive());
        let multi: Vec<_> = headers
            .get_all("x-multi")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(multi, ["a", "b"]);
    }

    #[test]
    fn framing_and_websocket_validation_are_explicit() {
        let mut headers = HeaderMap::new();
        headers.append("content-length", HeaderValue::from_static("1"));
        headers.append("content-length", HeaderValue::from_static("2"));
        assert!(!valid_framing(&headers));
        headers.remove("content-length");
        headers.insert("content-length", HeaderValue::from_static("1"));
        headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        assert!(!valid_framing(&headers));
        for (name, value) in [
            ("upgrade", "WebSocket"),
            ("connection", "keep-alive, Upgrade"),
            ("sec-websocket-key", "key"),
            ("sec-websocket-version", "13"),
        ] {
            insert(&mut headers, name, value);
        }
        assert!(valid_websocket(&headers));
    }

    #[tokio::test]
    async fn mapped_ipv6_cannot_bypass_route_deny_cidrs_and_matches_ipv4_allow_cidrs() {
        for deny in [false, true] {
            let mut cfg = vaelway_core::VaelwayConfig::default();
            cfg.services.insert(
                "app".into(),
                vaelway_core::config::ServiceConfig {
                    upstreams: vec![vaelway_core::config::UpstreamConfig {
                        address: "127.0.0.1:9000".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            );
            let mut route = vaelway_core::config::HttpRouteConfig::for_service("app");
            let nets = vec!["192.0.2.0/24".parse().unwrap()];
            route.ip_filter = Some(vaelway_core::config::IpFilterConfig {
                allow: if deny { Vec::new() } else { nets.clone() },
                deny: if deny { nets } else { Vec::new() },
                ..vaelway_core::config::IpFilterConfig::default()
            });
            cfg.routes.insert("app".into(), route);
            let snapshot = RuntimeSnapshot::compile("test", 1, cfg, &BTreeMap::new()).unwrap();
            let result = Middleware::default()
                .security(
                    &snapshot.http_hosts.fallback.routes[0],
                    &mut HeaderMap::new(),
                    "::ffff:192.0.2.1".parse().unwrap(),
                    &IpListRegistry::new(),
                )
                .await;
            assert_eq!(result.is_err(), deny);
        }
    }
}
