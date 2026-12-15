//! Lock-free immutable runtime snapshot compiled from merged configuration and authoritative weights.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use ipnet::IpNet;
use time::OffsetDateTime;

use crate::config::{
    AutoRollbackConfig, BulkheadConfig, CircuitBreakerConfig, CompressionConfig, CorsConfig,
    HeaderMatch, HeaderMutationConfig, HealthCheckConfig, Http3Config, IpFilterConfig,
    JwtAuthConfig, LbAlgorithm, ListenerProtocol, PassiveHealthConfig, PathRewriteConfig,
    ProxyProtocolInboundConfig, ProxyProtocolVersion, RateLimitConfig, RetryConfig,
    RouteTimeoutsConfig, SecurityHeadersConfig, SlotPinningConfig, TcpHealthCheckConfig,
    TcpTlsMode, TrafficMirrorConfig, UpstreamProtocol, UpstreamTlsConfig, VaelwayConfig,
};
use crate::error::{VaelwayError, ValidationIssue};

/// Pre-validated, lock-free immutable runtime snapshot swapped via `ArcSwap<RuntimeSnapshot>`.
#[derive(Clone, Debug)]
pub struct RuntimeSnapshot {
    /// Revision identifier associated with this snapshot (e.g., `"boot"`, `"rev-0001"`).
    pub revision_id: String,
    /// Monotonically increasing snapshot generation number.
    pub generation: u64,
    /// Timestamp when this snapshot was compiled.
    pub built_at: OffsetDateTime,
    /// Canonical merged configuration backing this snapshot.
    pub config: VaelwayConfig,
    /// Trusted downstream proxy CIDRs whose forwarding headers are honored.
    pub trusted_proxies: Vec<IpNet>,
    /// Named IP lists whose entries are treated as trusted downstream proxies.
    pub trusted_proxies_lists: Vec<String>,
    /// Global edge IP allow/deny filter.
    pub global_ip_filter: Option<IpFilterConfig>,
    /// Evaluate `global_ip_filter` using forwarded client IP when behind a trusted proxy.
    pub ip_filter_use_forwarded_ip: bool,
    /// Optional global default dynamic compression policy (`security.compression`).
    pub compression: Option<CompressionConfig>,
    /// Compiled network listeners.
    pub listeners: Vec<CompiledListener>,
    /// Compiled L7 host buckets (`exact`, `wildcards`, `fallback`).
    pub http_hosts: CompiledHttpHosts,
    /// Compiled L7 upstream services keyed by service name.
    pub services: BTreeMap<String, CompiledService>,
    /// Compiled L4 TCP / protocol-aware TLS services keyed by service name.
    pub tcp_services: BTreeMap<String, CompiledTcpService>,
}

impl RuntimeSnapshot {
    /// Validates `config`, applies `authoritative_weights` from `DeploymentManager`, and compiles
    /// a deterministic [`RuntimeSnapshot`].
    pub fn compile(
        revision_id: impl Into<String>,
        generation: u64,
        config: VaelwayConfig,
        authoritative_weights: &BTreeMap<String, BTreeMap<String, u8>>,
    ) -> Result<Self, VaelwayError> {
        config.validate().map_err(VaelwayError::Validation)?;

        let revision_id = revision_id.into();
        let listeners = compile_listeners(&config);
        let services = compile_services(&config, generation, authoritative_weights)?;
        let http_hosts = compile_http_hosts(&config)?;
        let tcp_services = compile_tcp_services(&config);

        Ok(Self {
            revision_id,
            generation,
            built_at: OffsetDateTime::now_utc(),
            trusted_proxies: config.security.trusted_proxies.clone(),
            trusted_proxies_lists: config.security.trusted_proxies_lists.clone(),
            global_ip_filter: config.security.ip_filter.clone(),
            ip_filter_use_forwarded_ip: config.security.ip_filter_use_forwarded_ip,
            compression: config.security.compression.clone(),
            config,
            listeners,
            http_hosts,
            services,
            tcp_services,
        })
    }
}

/// Compiled network listener specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledListener {
    /// Listener name.
    pub name: String,
    /// Socket address to bind.
    pub bind: SocketAddr,
    /// Listener protocol (`Http`, `Https`, `Tcp`).
    pub protocol: ListenerProtocol,
    /// Whether TLS termination is enabled.
    pub tls: bool,
    /// Whether HTTP/2 ALPN is enabled.
    pub http2: bool,
    /// Whether cleartext HTTP/2 prior-knowledge (`h2c`) is accepted.
    pub h2c: bool,
    /// Target HTTPS port for `308` redirects when configured on an HTTP listener.
    pub redirect_https_port: Option<u16>,
    /// Read timeout.
    pub read_timeout: Duration,
    /// Write timeout.
    pub write_timeout: Duration,
    /// Idle keep-alive timeout.
    pub idle_timeout: Duration,
    /// Graceful drain timeout.
    pub drain_timeout: Duration,
    /// Optional concurrent connection cap.
    pub max_connections: Option<usize>,
    /// Inbound `HAProxy` PROXY protocol v1/v2 settings.
    pub proxy_protocol: ProxyProtocolInboundConfig,
    /// Optional HTTP/3 over QUIC settings (startup-only).
    pub http3: Option<Http3Config>,
}

/// Compiled L7 HTTP host routing buckets.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CompiledHttpHosts {
    /// Exact lowercase hostname -> route bucket.
    pub exact: BTreeMap<String, CompiledHostBucket>,
    /// Wildcard patterns (`"*.example.com"`) ordered most-specific first.
    pub wildcards: Vec<(String, CompiledHostBucket)>,
    /// Catch-all `"*"` host bucket.
    pub fallback: CompiledHostBucket,
}

/// Ordered list of compiled HTTP routes sharing a host matcher.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CompiledHostBucket {
    /// Normalized host pattern (`"api.example.com"`, `"*.example.com"`, or `"*"`).
    pub host_pattern: String,
    /// Routes sorted by `priority` descending, then route name ascending.
    pub routes: Vec<CompiledRoute>,
}

/// Compiled L7 HTTP route specification.
#[derive(Clone, Debug, PartialEq)]
pub struct CompiledRoute {
    /// Route name.
    pub name: String,
    /// Priority (higher wins).
    pub priority: i32,
    /// `matchit`-compatible path patterns.
    pub paths: Vec<String>,
    /// Allowed HTTP methods (empty allows all methods).
    pub methods: Vec<http::Method>,
    /// Lowercased header match rules.
    pub headers: BTreeMap<String, HeaderMatch>,
    /// Target [`CompiledService`] key.
    pub service: String,
    /// Edge-local response.
    pub respond: Option<crate::config::StaticResponseConfig>,
    /// Edge-local redirect.
    pub redirect: Option<crate::config::StaticRedirectConfig>,
    /// Edge-local static file server.
    pub file_server: Option<crate::config::FileServerConfig>,
    /// HTTP authentication subrequest.
    pub forward_auth: Option<crate::config::ForwardAuthConfig>,
    /// Optional path rewrite config.
    pub rewrite: Option<PathRewriteConfig>,
    /// Optional route timeout overrides.
    pub timeouts: Option<RouteTimeoutsConfig>,
    /// Optional retry policy.
    pub retry: Option<RetryConfig>,
    /// Optional GCRA rate limit policy.
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional Ed25519 JWT/JWKS verification policy.
    pub jwt_auth: Option<JwtAuthConfig>,
    /// Shared allocation of `jwt_auth` for zero-clone verifier construction on the hot path.
    pub jwt_auth_arc: Option<std::sync::Arc<JwtAuthConfig>>,
    /// Optional OIDC Authorization Code + PKCE policy (hot-reloadable).
    pub oidc: Option<crate::config::OidcConfig>,
    /// Optional client CIDR allow/deny filter.
    pub ip_filter: Option<IpFilterConfig>,
    /// Resolved maximum request body size in bytes.
    pub max_body_bytes: u64,
    /// Optional security response headers.
    pub security_headers: Option<SecurityHeadersConfig>,
    /// Optional route-level CORS policy.
    pub cors: Option<CorsConfig>,
    /// Optional per-route dynamic compression policy.
    pub compression: Option<CompressionConfig>,
    /// Optional bounded async traffic mirroring policy (hot-reloadable).
    pub mirror: Option<TrafficMirrorConfig>,
    /// Upstream request header mutations.
    pub request_headers: HeaderMutationConfig,
    /// Client response header mutations.
    pub response_headers: HeaderMutationConfig,
    /// Whether HTTP `Upgrade` / WebSocket tunneling is enabled.
    pub websocket: bool,
}

/// Compiled L7 service specification with authoritative slot weights.
#[derive(Clone, Debug, PartialEq)]
pub struct CompiledService {
    /// Preserve original HTTP authority.
    pub preserve_host: bool,
    /// Explicit backend Host.
    pub upstream_host: Option<String>,
    /// Service name.
    pub name: String,
    /// Upstream wire protocol.
    pub protocol: UpstreamProtocol,
    /// Load-balancing algorithm.
    pub lb: LbAlgorithm,
    /// Named deployment slots carrying authoritative weights.
    pub slots: BTreeMap<String, CompiledSlot>,
    /// Optional header/cookie slot pinning rules.
    pub slot_pinning: Option<SlotPinningConfig>,
    /// Optional automatic rollback configuration.
    pub auto_rollback: Option<AutoRollbackConfig>,
    /// Optional active HTTP health check config.
    pub health_check: Option<HealthCheckConfig>,
    /// Optional passive health ejection config.
    pub passive_health: Option<PassiveHealthConfig>,
    /// Optional circuit breaker config.
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Optional concurrency bulkhead config.
    pub bulkhead: Option<BulkheadConfig>,
    /// Upstream TLS client settings.
    pub tls_upstream: UpstreamTlsConfig,
    /// Optional outbound PROXY protocol header version.
    pub proxy_protocol_out: Option<ProxyProtocolVersion>,
    /// Upstream TCP connect timeout.
    pub connect_timeout: Duration,
    /// Default request timeout.
    pub request_timeout: Duration,
}

/// Compiled Blue/Green deployment slot inside a [`CompiledService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledSlot {
    /// Slot name (`"default"`, `"blue"`, `"green"`, ...).
    pub name: String,
    /// Traffic weight (`0..=100`).
    pub weight: u8,
    /// Slot generation bumped on promotion/shift for auto-rollback counter isolation.
    pub generation: u64,
    /// Upstream backend targets assigned to this slot.
    pub upstreams: Vec<UpstreamTarget>,
}

/// Compiled upstream backend endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Upstream `host:port` address.
    pub address: String,
    /// Relative load-balancing weight.
    pub weight: u32,
    /// Optional per-upstream concurrent connection cap.
    pub max_conns: Option<usize>,
}

/// Compiled L4 TCP / protocol-aware TLS service specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledTcpService {
    /// TCP service name.
    pub name: String,
    /// Target TCP listener name.
    pub listener: String,
    /// L4 TLS/forwarding mode.
    pub mode: TcpTlsMode,
    /// Lowercased SNI matchers.
    pub sni: Vec<String>,
    /// Load-balancing algorithm.
    pub lb: LbAlgorithm,
    /// Upstream backend targets.
    pub upstreams: Vec<UpstreamTarget>,
    /// Upstream TLS re-encryption settings.
    pub upstream_tls: UpstreamTlsConfig,
    /// Optional outbound PROXY protocol header version.
    pub proxy_protocol_out: Option<ProxyProtocolVersion>,
    /// Whether non-TLS clients are rejected.
    pub require_tls: bool,
    /// Optional TCP connect health probe settings.
    pub health_check: Option<TcpHealthCheckConfig>,
    /// Optional client CIDR/named-list allow/deny filter evaluated pre-TLS.
    pub ip_filter: Option<IpFilterConfig>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Idle connection timeout.
    pub idle_timeout: Duration,
}

fn compile_listeners(config: &VaelwayConfig) -> Vec<CompiledListener> {
    config
        .listeners
        .iter()
        .map(|(name, l)| CompiledListener {
            name: name.clone(),
            bind: l.bind,
            protocol: l.protocol,
            tls: l.tls,
            http2: l.http2,
            h2c: l.h2c,
            redirect_https_port: l.redirect_https_port,
            read_timeout: l.read_timeout.as_duration(),
            write_timeout: l.write_timeout.as_duration(),
            idle_timeout: l.idle_timeout.as_duration(),
            drain_timeout: l.drain_timeout.as_duration(),
            max_connections: l.max_connections,
            proxy_protocol: l.proxy_protocol.clone(),
            http3: l.http3.clone(),
        })
        .collect()
}

fn compile_services(
    config: &VaelwayConfig,
    generation: u64,
    authoritative_weights: &BTreeMap<String, BTreeMap<String, u8>>,
) -> Result<BTreeMap<String, CompiledService>, VaelwayError> {
    let mut compiled = BTreeMap::new();

    for (svc_name, svc) in &config.services {
        let mut slots = BTreeMap::new();
        if svc.slots.is_empty() {
            slots.insert(
                "default".to_owned(),
                CompiledSlot {
                    name: "default".to_owned(),
                    weight: 100,
                    generation,
                    upstreams: svc
                        .upstreams
                        .iter()
                        .map(|u| UpstreamTarget {
                            address: u.address.clone(),
                            weight: u.weight,
                            max_conns: u.max_conns,
                        })
                        .collect(),
                },
            );
        } else {
            for (slot_name, slot) in &svc.slots {
                slots.insert(
                    slot_name.clone(),
                    CompiledSlot {
                        name: slot_name.clone(),
                        weight: slot.weight,
                        generation,
                        upstreams: slot
                            .upstreams
                            .iter()
                            .map(|u| UpstreamTarget {
                                address: u.address.clone(),
                                weight: u.weight,
                                max_conns: u.max_conns,
                            })
                            .collect(),
                    },
                );
            }
        }

        if let Some(auth_slots) = authoritative_weights.get(svc_name) {
            for (slot_name, &weight) in auth_slots {
                if weight > 100 {
                    return Err(VaelwayError::Validation(vec![ValidationIssue::new(
                        format!("services.{svc_name}.slots.{slot_name}.weight"),
                        format!("authoritative slot weight {weight} exceeds maximum 100"),
                    )]));
                }
                if let Some(slot) = slots.get_mut(slot_name) {
                    slot.weight = weight;
                }
            }
        }

        let total_weight: u32 = slots.values().map(|s| u32::from(s.weight)).sum();
        if total_weight > 100 {
            return Err(VaelwayError::Validation(vec![ValidationIssue::new(
                format!("services.{svc_name}.slots"),
                format!("compiled slot weight sum {total_weight} exceeds 100"),
            )]));
        }

        compiled.insert(
            svc_name.clone(),
            CompiledService {
                preserve_host: svc.preserve_host,
                upstream_host: svc.upstream_host.clone(),
                name: svc_name.clone(),
                protocol: svc.protocol,
                lb: svc.lb,
                slots,
                slot_pinning: svc.slot_pinning.clone(),
                auto_rollback: svc.auto_rollback.clone(),
                health_check: svc.health_check.clone(),
                passive_health: svc.passive_health.clone(),
                circuit_breaker: svc.circuit_breaker.clone(),
                bulkhead: svc.bulkhead.clone(),
                tls_upstream: svc.tls_upstream.clone(),
                proxy_protocol_out: svc.proxy_protocol_out,
                connect_timeout: svc.connect_timeout.as_duration(),
                request_timeout: svc.request_timeout.as_duration(),
            },
        );
    }

    Ok(compiled)
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered host/route compilation kept together for review"
)]
fn compile_http_hosts(config: &VaelwayConfig) -> Result<CompiledHttpHosts, VaelwayError> {
    let mut exact: BTreeMap<String, CompiledHostBucket> = BTreeMap::new();
    let mut wildcard_map: BTreeMap<String, CompiledHostBucket> = BTreeMap::new();
    let mut fallback = CompiledHostBucket {
        host_pattern: "*".to_owned(),
        routes: Vec::new(),
    };

    for (route_name, route) in &config.routes {
        let mut methods = Vec::with_capacity(route.methods.len());
        for raw_method in &route.methods {
            let parsed = http::Method::from_bytes(raw_method.as_bytes()).map_err(|err| {
                VaelwayError::Validation(vec![ValidationIssue::new(
                    format!("routes.{route_name}.methods"),
                    format!("invalid HTTP method '{raw_method}': {err}"),
                )])
            })?;
            methods.push(parsed);
        }

        let paths = if route.paths.is_empty() {
            vec!["/".to_owned(), "/{*rest}".to_owned()]
        } else {
            route.paths.clone()
        };

        let headers = route
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        let compiled_route = CompiledRoute {
            name: route_name.clone(),
            priority: route.priority,
            paths,
            methods,
            headers,
            service: route.service.clone(),
            respond: route.respond.clone(),
            redirect: route.redirect.clone(),
            file_server: route.file_server.clone(),
            forward_auth: route.forward_auth.clone(),
            rewrite: route.rewrite.clone(),
            timeouts: route.timeouts.clone(),
            retry: route.retry.clone(),
            rate_limit: route.rate_limit.clone(),
            jwt_auth: route.jwt_auth.clone(),
            jwt_auth_arc: route.jwt_auth.clone().map(std::sync::Arc::new),
            oidc: route.oidc.clone(),
            ip_filter: route.ip_filter.clone(),
            max_body_bytes: route
                .max_body_bytes
                .unwrap_or(config.security.default_max_body_bytes)
                .as_u64(),
            security_headers: route.security_headers.clone(),
            cors: route.cors.clone(),
            compression: route.compression.clone(),
            mirror: route.mirror.clone(),
            request_headers: route.request_headers.clone(),
            response_headers: route.response_headers.clone(),
            websocket: route.websocket,
        };

        if route.hosts.is_empty() {
            fallback.routes.push(compiled_route);
            continue;
        }

        for raw_host in &route.hosts {
            let host = raw_host.to_ascii_lowercase();
            if host == "*" {
                fallback.routes.push(compiled_route.clone());
            } else if host.starts_with("*.") {
                wildcard_map
                    .entry(host.clone())
                    .or_insert_with(|| CompiledHostBucket {
                        host_pattern: host,
                        routes: Vec::new(),
                    })
                    .routes
                    .push(compiled_route.clone());
            } else {
                exact
                    .entry(host.clone())
                    .or_insert_with(|| CompiledHostBucket {
                        host_pattern: host,
                        routes: Vec::new(),
                    })
                    .routes
                    .push(compiled_route.clone());
            }
        }
    }

    for bucket in exact.values_mut() {
        sort_bucket_routes(&mut bucket.routes);
    }
    let mut wildcards: Vec<(String, CompiledHostBucket)> = wildcard_map.into_iter().collect();
    for (_, bucket) in &mut wildcards {
        sort_bucket_routes(&mut bucket.routes);
    }
    wildcards.sort_by(|(a, _), (b, _)| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sort_bucket_routes(&mut fallback.routes);

    Ok(CompiledHttpHosts {
        exact,
        wildcards,
        fallback,
    })
}

fn sort_bucket_routes(routes: &mut [CompiledRoute]) {
    routes.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn compile_tcp_services(config: &VaelwayConfig) -> BTreeMap<String, CompiledTcpService> {
    config
        .tcp_services
        .iter()
        .map(|(name, tcp)| {
            (
                name.clone(),
                CompiledTcpService {
                    name: name.clone(),
                    listener: tcp.listener.clone(),
                    mode: tcp.mode,
                    sni: tcp.sni.iter().map(|s| s.to_ascii_lowercase()).collect(),
                    lb: tcp.lb,
                    upstreams: tcp
                        .upstreams
                        .iter()
                        .map(|u| UpstreamTarget {
                            address: u.address.clone(),
                            weight: u.weight,
                            max_conns: u.max_conns,
                        })
                        .collect(),
                    upstream_tls: tcp.upstream_tls.clone(),
                    proxy_protocol_out: tcp.proxy_protocol_out,
                    require_tls: tcp.require_tls,
                    health_check: tcp.health_check.clone(),
                    ip_filter: tcp.ip_filter.clone(),
                    connect_timeout: tcp.connect_timeout.as_duration(),
                    idle_timeout: tcp.idle_timeout.as_duration(),
                },
            )
        })
        .collect()
}
