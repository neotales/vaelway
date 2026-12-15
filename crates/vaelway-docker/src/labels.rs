//! Pure parser translating Docker container metadata and `vaelway.*` labels into a [`ConfigPatch`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use bollard::models::{ContainerSummary, ContainerSummaryStateEnum, PortSummaryTypeEnum};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, warn};
use vaelway_core::config::{
    CompressionAlgorithm, CompressionConfig, CorsConfig, DockerProviderConfig, HealthCheckConfig,
    HttpRouteConfig, IpFilterConfig, LbAlgorithm, PathRewriteConfig, ProxyProtocolVersion,
    RateLimitConfig, RateLimitKeyBy, ServiceConfig, SlotConfig, TcpServiceConfig, TcpTlsMode,
    UpstreamConfig, UpstreamProtocol, UpstreamTlsConfig, ZstdLevel, is_valid_cors_origin_pattern,
    is_valid_http_header_name, is_valid_ip_list_name, validate_compression_policy,
    validate_cors_policy,
};
use vaelway_core::traits::ConfigPatch;
use vaelway_core::types::{ConfigByteSize, ConfigDuration};

/// Priority assigned to Docker-discovered [`ConfigPatch`] updates (`file=100`, `docker=200`, `admin=300`).
pub const DOCKER_PATCH_PRIORITY: u16 = 200;

/// Source identifier used in Docker-emitted [`ConfigPatch`] updates.
pub const DOCKER_SOURCE_NAME: &str = "docker";

/// Options controlling how container labels and endpoints are interpreted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelParseOptions {
    /// Label prefix scanned on containers (defaults to `"vaelway"`).
    pub label_prefix: String,
    /// Discover containers even when `<prefix>.enable=true` is omitted (unless `false`).
    pub exposed_by_default: bool,
    /// Preferred Docker network name when resolving container IP addresses.
    pub network: Option<String>,
}

impl Default for LabelParseOptions {
    fn default() -> Self {
        Self {
            label_prefix: "vaelway".to_owned(),
            exposed_by_default: false,
            network: None,
        }
    }
}

impl From<&DockerProviderConfig> for LabelParseOptions {
    fn from(config: &DockerProviderConfig) -> Self {
        Self {
            label_prefix: config.label_prefix.clone(),
            exposed_by_default: config.exposed_by_default,
            network: config.network.clone(),
        }
    }
}

/// Error returned when a container carries invalid `vaelway.*` label values or lacks a usable endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LabelParseError {
    /// A known label key contained an unparseable or out-of-range value.
    #[error("invalid value for label '{label}': {reason}")]
    InvalidLabelValue {
        /// Fully-qualified Docker label key.
        label: String,
        /// Human-readable reason explaining why the value was rejected.
        reason: String,
    },
    /// No container IP/port or published host port could be resolved.
    #[error("could not resolve upstream address: {0}")]
    UnresolvableEndpoint(String),
}

/// Parses a slice of Docker [`ContainerSummary`] records using [`DockerProviderConfig`] into a [`ConfigPatch`].
///
/// Invalid containers are logged at `WARN` level and skipped without breaking healthy containers.
pub fn parse_containers(
    containers: &[ContainerSummary],
    config: &DockerProviderConfig,
) -> ConfigPatch {
    let options = LabelParseOptions::from(config);
    parse_containers_with_options(containers, &options)
}

/// Parses a slice of Docker [`ContainerSummary`] records using explicit [`LabelParseOptions`].
///
/// Invalid containers are logged at `WARN` level and skipped without breaking healthy containers.
pub fn parse_containers_with_options(
    containers: &[ContainerSummary],
    options: &LabelParseOptions,
) -> ConfigPatch {
    let prefix_root = normalized_prefix(&options.label_prefix);
    let prefix_dot = format!("{prefix_root}.");

    // Sort containers deterministically so identical container sets produce identical ConfigPatches.
    let mut sorted: Vec<&ContainerSummary> = containers.iter().collect();
    sorted.sort_by(|a, b| {
        container_sort_key(a)
            .cmp(&container_sort_key(b))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut services: BTreeMap<String, ServiceAccumulator> = BTreeMap::new();
    let mut routes: BTreeMap<String, HttpRouteConfig> = BTreeMap::new();
    let mut tcp_services: BTreeMap<String, TcpServiceAccumulator> = BTreeMap::new();
    let mut acme_domains: BTreeSet<String> = BTreeSet::new();

    for container in sorted {
        if !is_container_running(container) {
            continue;
        }

        match parse_single_container(container, &prefix_dot, options) {
            Ok(Some(parsed)) => {
                if let Some(l7) = parsed.l7 {
                    let svc_acc = services
                        .entry(l7.service_name.clone())
                        .or_insert_with(|| ServiceAccumulator::new(l7.protocol, l7.lb));
                    svc_acc.merge_service_attrs(&l7);
                    svc_acc.add_slot_upstream(&l7.slot_name, l7.slot_weight, l7.upstream);

                    for (route_key, route_cfg) in l7.routes {
                        routes.entry(route_key).or_insert(route_cfg);
                    }
                    acme_domains.extend(l7.acme_domains);
                }

                for tcp in parsed.tcp_services {
                    let tcp_acc = tcp_services
                        .entry(tcp.name.clone())
                        .or_insert_with(|| TcpServiceAccumulator::from_parsed(&tcp));
                    tcp_acc.merge(&tcp);
                }
            }
            Ok(None) => {}
            Err(err) => {
                let cid = container_display_name(container);
                metrics::counter!("vaelway_docker_label_errors_total").increment(1);
                warn!(container = %cid, error = %err, "skipping docker container with invalid vaelway labels");
            }
        }
    }

    let mut patch = ConfigPatch::empty(DOCKER_SOURCE_NAME, DOCKER_PATCH_PRIORITY);
    patch.services = services
        .into_iter()
        .map(|(name, acc)| (name, acc.build()))
        .collect();
    patch.routes = routes;
    patch.tcp_services = tcp_services
        .into_iter()
        .map(|(name, acc)| (name, acc.build()))
        .collect();
    patch.acme_domains = acme_domains.into_iter().collect();
    patch
}

struct ParsedContainer {
    l7: Option<ParsedL7Service>,
    tcp_services: Vec<ParsedTcpService>,
}

struct ParsedL7Service {
    preserve_host: Option<bool>,
    upstream_host: Option<String>,
    service_name: String,
    slot_name: String,
    slot_weight: Option<u8>,
    protocol: Option<UpstreamProtocol>,
    lb: Option<LbAlgorithm>,
    proxy_protocol_out: Option<ProxyProtocolVersion>,
    health_check: Option<HealthCheckConfig>,
    upstream: UpstreamConfig,
    routes: BTreeMap<String, HttpRouteConfig>,
    acme_domains: BTreeSet<String>,
}

struct ParsedTcpService {
    name: String,
    listener: Option<String>,
    mode: TcpTlsMode,
    sni: Vec<String>,
    lb: Option<LbAlgorithm>,
    upstream: UpstreamConfig,
    upstream_tls: UpstreamTlsConfig,
    proxy_protocol_out: Option<ProxyProtocolVersion>,
    require_tls: Option<bool>,
    ip_filter_allow_lists: Vec<String>,
    ip_filter_deny_lists: Vec<String>,
}

struct ServiceAccumulator {
    preserve_host: Option<bool>,
    upstream_host: Option<String>,
    protocol: UpstreamProtocol,
    protocol_explicit: bool,
    lb: LbAlgorithm,
    lb_explicit: bool,
    proxy_protocol_out: Option<ProxyProtocolVersion>,
    health_check: Option<HealthCheckConfig>,
    slots: BTreeMap<String, SlotAccumulator>,
}

impl ServiceAccumulator {
    fn new(protocol: Option<UpstreamProtocol>, lb: Option<LbAlgorithm>) -> Self {
        Self {
            preserve_host: None,
            upstream_host: None,
            protocol: protocol.unwrap_or_default(),
            protocol_explicit: protocol.is_some(),
            lb: lb.unwrap_or_default(),
            lb_explicit: lb.is_some(),
            proxy_protocol_out: None,
            health_check: None,
            slots: BTreeMap::new(),
        }
    }

    fn merge_service_attrs(&mut self, parsed: &ParsedL7Service) {
        if self.preserve_host.is_none() {
            self.preserve_host = parsed.preserve_host;
        }
        if self.upstream_host.is_none() {
            self.upstream_host.clone_from(&parsed.upstream_host);
        }
        if let Some(proto) = parsed.protocol
            && !self.protocol_explicit
        {
            self.protocol = proto;
            self.protocol_explicit = true;
        }
        if let Some(lb) = parsed.lb
            && !self.lb_explicit
        {
            self.lb = lb;
            self.lb_explicit = true;
        }
        if self.proxy_protocol_out.is_none() {
            self.proxy_protocol_out = parsed.proxy_protocol_out;
        }
        if self.health_check.is_none()
            && let Some(hc) = &parsed.health_check
        {
            self.health_check = Some(hc.clone());
        }
    }

    fn add_slot_upstream(&mut self, slot_name: &str, weight: Option<u8>, upstream: UpstreamConfig) {
        let slot = self
            .slots
            .entry(slot_name.to_owned())
            .or_insert_with(|| SlotAccumulator {
                explicit_weight: weight,
                upstreams: BTreeMap::new(),
            });
        if slot.explicit_weight.is_none() && weight.is_some() {
            slot.explicit_weight = weight;
        }
        slot.upstreams
            .entry(upstream.address.clone())
            .or_insert(upstream);
    }

    fn build(self) -> ServiceConfig {
        let any_explicit_weight = self.slots.values().any(|s| s.explicit_weight.is_some());
        let mut slots = BTreeMap::new();
        for (idx, (slot_name, slot_acc)) in self.slots.into_iter().enumerate() {
            let weight = match slot_acc.explicit_weight {
                Some(w) => w,
                None if !any_explicit_weight && idx == 0 => 100,
                None => 0,
            };
            slots.insert(
                slot_name,
                SlotConfig {
                    weight,
                    upstreams: slot_acc.upstreams.into_values().collect(),
                },
            );
        }

        let tls_upstream = UpstreamTlsConfig {
            enabled: matches!(self.protocol, UpstreamProtocol::Https),
            ..UpstreamTlsConfig::default()
        };

        ServiceConfig {
            preserve_host: self.preserve_host.unwrap_or(true),
            upstream_host: self.upstream_host,
            protocol: self.protocol,
            lb: self.lb,
            slots,
            upstreams: Vec::new(),
            health_check: self.health_check,
            tls_upstream,
            proxy_protocol_out: self.proxy_protocol_out,
            ..ServiceConfig::default()
        }
    }
}

struct SlotAccumulator {
    explicit_weight: Option<u8>,
    upstreams: BTreeMap<String, UpstreamConfig>,
}

struct TcpServiceAccumulator {
    listener: String,
    mode: TcpTlsMode,
    sni: BTreeSet<String>,
    lb: LbAlgorithm,
    lb_explicit: bool,
    upstreams: BTreeMap<String, UpstreamConfig>,
    upstream_tls: UpstreamTlsConfig,
    proxy_protocol_out: Option<ProxyProtocolVersion>,
    require_tls: bool,
    ip_filter_allow_lists: BTreeSet<String>,
    ip_filter_deny_lists: BTreeSet<String>,
}

impl TcpServiceAccumulator {
    fn from_parsed(parsed: &ParsedTcpService) -> Self {
        Self {
            listener: parsed.listener.clone().unwrap_or_default(),
            mode: parsed.mode,
            sni: parsed.sni.iter().cloned().collect(),
            lb: parsed.lb.unwrap_or_default(),
            lb_explicit: parsed.lb.is_some(),
            upstreams: BTreeMap::new(),
            upstream_tls: parsed.upstream_tls.clone(),
            proxy_protocol_out: parsed.proxy_protocol_out,
            require_tls: parsed.require_tls.unwrap_or(true),
            ip_filter_allow_lists: parsed.ip_filter_allow_lists.iter().cloned().collect(),
            ip_filter_deny_lists: parsed.ip_filter_deny_lists.iter().cloned().collect(),
        }
    }

    fn merge(&mut self, parsed: &ParsedTcpService) {
        if self.listener.is_empty()
            && let Some(listener) = &parsed.listener
        {
            self.listener.clone_from(listener);
        }
        self.sni.extend(parsed.sni.iter().cloned());
        if !self.lb_explicit
            && let Some(lb) = parsed.lb
        {
            self.lb = lb;
            self.lb_explicit = true;
        }
        self.upstream_tls.enabled |= parsed.upstream_tls.enabled;
        if self.upstream_tls.server_name.is_none() {
            self.upstream_tls
                .server_name
                .clone_from(&parsed.upstream_tls.server_name);
        }
        if self.upstream_tls.ca_pem.is_none() {
            self.upstream_tls
                .ca_pem
                .clone_from(&parsed.upstream_tls.ca_pem);
        }
        self.upstream_tls.insecure_skip_verify |= parsed.upstream_tls.insecure_skip_verify;
        self.upstream_tls.postgres_direct |= parsed.upstream_tls.postgres_direct;
        if self.proxy_protocol_out.is_none() {
            self.proxy_protocol_out = parsed.proxy_protocol_out;
        }
        if let Some(req) = parsed.require_tls {
            self.require_tls = req;
        }
        self.upstreams
            .entry(parsed.upstream.address.clone())
            .or_insert_with(|| parsed.upstream.clone());
        self.ip_filter_allow_lists
            .extend(parsed.ip_filter_allow_lists.iter().cloned());
        self.ip_filter_deny_lists
            .extend(parsed.ip_filter_deny_lists.iter().cloned());
    }

    fn build(self) -> TcpServiceConfig {
        let ip_filter =
            if self.ip_filter_allow_lists.is_empty() && self.ip_filter_deny_lists.is_empty() {
                None
            } else {
                Some(IpFilterConfig {
                    allow_lists: self.ip_filter_allow_lists.into_iter().collect(),
                    deny_lists: self.ip_filter_deny_lists.into_iter().collect(),
                    ..IpFilterConfig::default()
                })
            };
        TcpServiceConfig {
            listener: self.listener,
            mode: self.mode,
            sni: self.sni.into_iter().collect(),
            lb: self.lb,
            upstreams: self.upstreams.into_values().collect(),
            upstream_tls: self.upstream_tls,
            proxy_protocol_out: self.proxy_protocol_out,
            require_tls: self.require_tls,
            ip_filter,
            ..TcpServiceConfig::default()
        }
    }
}

#[derive(Default)]
struct RouteLabelBuilder {
    hosts: Vec<String>,
    paths: Vec<String>,
    methods: Vec<String>,
    strip_prefix: Option<String>,
    priority: Option<i32>,
    tls: Option<bool>,
    acme: Option<bool>,
    rate_limit: Option<RateLimitDraft>,
    cors: Option<CorsLabelDraft>,
    compression: Option<CompressionLabelDraft>,
    max_body_bytes: Option<ConfigByteSize>,
    websocket: Option<bool>,
    ip_filter_allow_lists: Vec<String>,
    ip_filter_deny_lists: Vec<String>,
    has_any_field: bool,
}

#[derive(Default, Clone)]
struct CorsLabelDraft {
    enabled: Option<bool>,
    allow_origins: Vec<String>,
    allow_methods: Vec<String>,
    allow_headers: Vec<String>,
    expose_headers: Vec<String>,
    allow_credentials: Option<bool>,
    max_age: Option<ConfigDuration>,
    allow_private_network: Option<bool>,
}

impl CorsLabelDraft {
    fn merge_into_config(&self, defaults: Option<&Self>) -> CorsConfig {
        let mut cfg = CorsConfig {
            enabled: self
                .enabled
                .or_else(|| defaults.and_then(|d| d.enabled))
                .unwrap_or(true),
            allow_origins: if self.allow_origins.is_empty() {
                defaults.map_or_default(|d| d.allow_origins.clone())
            } else {
                self.allow_origins.clone()
            },
            allow_headers: if self.allow_headers.is_empty() {
                defaults.map_or_default(|d| d.allow_headers.clone())
            } else {
                self.allow_headers.clone()
            },
            expose_headers: if self.expose_headers.is_empty() {
                defaults.map_or_default(|d| d.expose_headers.clone())
            } else {
                self.expose_headers.clone()
            },
            allow_credentials: self
                .allow_credentials
                .or_else(|| defaults.and_then(|d| d.allow_credentials))
                .unwrap_or(false),
            max_age: self.max_age.or_else(|| defaults.and_then(|d| d.max_age)),
            allow_private_network: self
                .allow_private_network
                .or_else(|| defaults.and_then(|d| d.allow_private_network))
                .unwrap_or(false),
            ..CorsConfig::default()
        };
        let methods = if self.allow_methods.is_empty() {
            defaults.map_or_default(|d| d.allow_methods.clone())
        } else {
            self.allow_methods.clone()
        };
        if !methods.is_empty() {
            cfg.allow_methods = methods;
        }
        cfg
    }
}

#[derive(Default, Clone)]
struct CompressionLabelDraft {
    enabled: Option<bool>,
    algorithms: Vec<CompressionAlgorithm>,
    algorithms_set: bool,
    min_bytes: Option<u64>,
    gzip_level: Option<u32>,
    brotli_quality: Option<u32>,
    zstd_level: Option<ZstdLevel>,
    exclude_content_types: Vec<String>,
}

impl CompressionLabelDraft {
    fn merge_into_config(&self, defaults: Option<&Self>) -> CompressionConfig {
        CompressionConfig {
            enabled: self
                .enabled
                .or_else(|| defaults.and_then(|d| d.enabled))
                .unwrap_or(true),
            algorithms: if self.algorithms_set {
                self.algorithms.clone()
            } else if let Some(d) = defaults.filter(|d| d.algorithms_set) {
                d.algorithms.clone()
            } else {
                CompressionConfig::default().algorithms
            },
            min_bytes: vaelway_core::types::ConfigByteSize::from_bytes(
                self.min_bytes
                    .or_else(|| defaults.and_then(|d| d.min_bytes))
                    .unwrap_or(1024),
            ),
            gzip_level: self
                .gzip_level
                .or_else(|| defaults.and_then(|d| d.gzip_level))
                .unwrap_or(4),
            brotli_quality: self
                .brotli_quality
                .or_else(|| defaults.and_then(|d| d.brotli_quality))
                .unwrap_or(4),
            zstd_level: self
                .zstd_level
                .or_else(|| defaults.and_then(|d| d.zstd_level))
                .unwrap_or_default(),
            exclude_content_types: if self.exclude_content_types.is_empty() {
                defaults.map_or_default(|d| d.exclude_content_types.clone())
            } else {
                self.exclude_content_types.clone()
            },
        }
    }
}

#[derive(Default, Clone)]
struct RateLimitDraft {
    second: Option<u32>,
    minute: Option<u32>,
    hour: Option<u32>,
    day: Option<u32>,
}

impl RateLimitDraft {
    fn is_set(&self) -> bool {
        self.second.is_some() || self.minute.is_some() || self.hour.is_some() || self.day.is_some()
    }

    fn into_config(self) -> RateLimitConfig {
        RateLimitConfig {
            per_second: self.second,
            per_minute: self.minute,
            per_hour: self.hour,
            per_day: self.day,
            key_by: RateLimitKeyBy::Ip,
            route_limit: None,
        }
    }
}

#[derive(Default)]
struct CollectedContainerLabels {
    preserve_host: Option<bool>,
    upstream_host: Option<String>,
    hc_host: Option<String>,
    service_name: Option<String>,
    slot_name: Option<String>,
    slot_weight: Option<u8>,
    container_port: Option<u16>,
    protocol: Option<UpstreamProtocol>,
    lb: Option<LbAlgorithm>,
    proxy_protocol_out: Option<ProxyProtocolVersion>,
    network_override: Option<String>,
    hc_path: Option<String>,
    hc_interval: Option<ConfigDuration>,
    default_route: RouteLabelBuilder,
    multi_routes: BTreeMap<String, RouteLabelBuilder>,
    default_tcp: Option<TcpLabelBuilder>,
    named_tcp: BTreeMap<String, TcpLabelBuilder>,
    has_l7_markers: bool,
}

impl CollectedContainerLabels {
    fn collect(
        labels: &HashMap<String, String>,
        prefix_dot: &str,
    ) -> Result<Self, LabelParseError> {
        let mut prefixed: Vec<(&str, &str)> = labels
            .iter()
            .filter_map(|(k, v)| k.strip_prefix(prefix_dot).map(|sub| (sub, v.as_str())))
            .collect();
        prefixed.sort_by(|a, b| a.0.cmp(b.0));

        let mut acc = Self::default();
        for (subkey, raw_val) in prefixed {
            acc.apply_label(prefix_dot, subkey, raw_val)?;
        }
        Ok(acc)
    }

    fn apply_label(
        &mut self,
        prefix_dot: &str,
        subkey: &str,
        raw_val: &str,
    ) -> Result<(), LabelParseError> {
        let full_key = format!("{prefix_dot}{subkey}");

        if let Some(http_rest) = subkey.strip_prefix("http.") {
            self.has_l7_markers = true;
            let Some((route_name, field)) = http_rest.split_once('.') else {
                warn!(label = %full_key, "ignoring malformed multi-route docker label");
                return Ok(());
            };
            if route_name.trim().is_empty() {
                return Err(LabelParseError::InvalidLabelValue {
                    label: full_key,
                    reason: "route name cannot be empty".to_owned(),
                });
            }
            let builder = self.multi_routes.entry(route_name.to_owned()).or_default();
            return apply_route_label(builder, &full_key, field, raw_val);
        }

        if let Some(tcp_rest) = subkey.strip_prefix("tcp.") {
            return self.apply_tcp(&full_key, tcp_rest, raw_val);
        }

        match subkey {
            "enable" => {}
            "service" => self.service_name = Some(parse_non_empty(&full_key, raw_val)?),
            "slot" => {
                self.has_l7_markers = true;
                self.slot_name = Some(parse_non_empty(&full_key, raw_val)?);
            }
            "weight" => {
                self.has_l7_markers = true;
                let w: u8 = parse_int(&full_key, raw_val)?;
                if w > 100 {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key,
                        reason: format!("weight {w} exceeds maximum 100"),
                    });
                }
                self.slot_weight = Some(w);
            }
            "port" => self.container_port = Some(parse_port(&full_key, raw_val)?),
            "protocol" => {
                self.has_l7_markers = true;
                self.protocol = Some(parse_upstream_protocol(&full_key, raw_val)?);
            }
            "network" => self.network_override = Some(parse_non_empty(&full_key, raw_val)?),
            "lb" => self.lb = Some(parse_lb_algorithm(&full_key, raw_val)?),
            "proxy_protocol_out" | "service.proxy_protocol_out" => {
                self.has_l7_markers = true;
                self.proxy_protocol_out = Some(parse_proxy_protocol_version(&full_key, raw_val)?);
            }
            "healthcheck.path" => {
                self.has_l7_markers = true;
                let path = parse_non_empty(&full_key, raw_val)?;
                if !path.starts_with('/') {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key,
                        reason: "healthcheck path must start with '/'".to_owned(),
                    });
                }
                self.hc_path = Some(path);
            }
            "healthcheck.host" => {
                self.has_l7_markers = true;
                self.hc_host = Some(parse_non_empty(&full_key, raw_val)?);
            }
            "preserve_host" => {
                self.has_l7_markers = true;
                self.preserve_host = Some(parse_bool(&full_key, raw_val)?);
            }
            "upstream_host" => {
                self.has_l7_markers = true;
                self.upstream_host = Some(parse_non_empty(&full_key, raw_val)?);
            }
            "healthcheck.interval" => {
                self.has_l7_markers = true;
                self.hc_interval = Some(parse_duration(&full_key, raw_val)?);
            }
            field if is_route_field(field) => {
                self.has_l7_markers = true;
                apply_route_label(&mut self.default_route, &full_key, field, raw_val)?;
            }
            _ => debug!(label = %full_key, "ignoring unrecognized docker label"),
        }
        Ok(())
    }
    fn apply_tcp(
        &mut self,
        full_key: &str,
        tcp_rest: &str,
        raw_val: &str,
    ) -> Result<(), LabelParseError> {
        if is_tcp_field(tcp_rest) {
            let builder = self
                .default_tcp
                .get_or_insert_with(TcpLabelBuilder::default);
            return apply_tcp_label(builder, full_key, tcp_rest, raw_val);
        }
        if tcp_rest.starts_with("upstream_tls.") || tcp_rest.starts_with("ip_filter.") {
            warn!(label = %full_key, "ignoring unrecognized docker tcp label");
            return Ok(());
        }
        if let Some((tcp_name, field)) = tcp_rest.split_once('.') {
            if tcp_name.trim().is_empty() {
                return Err(LabelParseError::InvalidLabelValue {
                    label: full_key.to_owned(),
                    reason: "tcp service name cannot be empty".to_owned(),
                });
            }
            if !is_tcp_field(field) {
                warn!(label = %full_key, "ignoring unrecognized docker tcp label");
                return Ok(());
            }
            let builder = self.named_tcp.entry(tcp_name.to_owned()).or_default();
            return apply_tcp_label(builder, full_key, field, raw_val);
        }
        warn!(label = %full_key, "ignoring unrecognized docker tcp label");
        Ok(())
    }
}

#[derive(Default)]
struct TcpLabelBuilder {
    mode: Option<TcpTlsMode>,
    listener: Option<String>,
    sni: Vec<String>,
    upstream_tls: Option<bool>,
    upstream_tls_server_name: Option<String>,
    upstream_tls_ca_pem: Option<std::path::PathBuf>,
    upstream_tls_insecure_skip_verify: Option<bool>,
    upstream_tls_postgres_direct: Option<bool>,
    proxy_protocol_out: Option<ProxyProtocolVersion>,
    require_tls: Option<bool>,
    port: Option<u16>,
    lb: Option<LbAlgorithm>,
    ip_filter_allow_lists: Vec<String>,
    ip_filter_deny_lists: Vec<String>,
}

fn parse_single_container(
    container: &ContainerSummary,
    prefix_dot: &str,
    options: &LabelParseOptions,
) -> Result<Option<ParsedContainer>, LabelParseError> {
    let empty_labels = HashMap::new();
    let labels = container.labels.as_ref().unwrap_or(&empty_labels);

    let enable_key = format!("{prefix_dot}enable");
    let enabled = match labels.get(&enable_key) {
        Some(raw) => Some(parse_bool(&enable_key, raw)?),
        None => None,
    };

    let should_expose = match enabled {
        Some(true) => true,
        Some(false) => false,
        None => options.exposed_by_default,
    };
    if !should_expose {
        return Ok(None);
    }

    let collected = CollectedContainerLabels::collect(labels, prefix_dot)?;
    let resolved_service = collected
        .service_name
        .clone()
        .or_else(|| default_service_name(container, labels))
        .ok_or_else(|| {
            LabelParseError::UnresolvableEndpoint("container has no name or ID".to_owned())
        })?;
    let preferred_network = collected
        .network_override
        .as_deref()
        .or(options.network.as_deref());

    let has_tcp = collected.default_tcp.is_some() || !collected.named_tcp.is_empty();
    let emit_l7 = !has_tcp || collected.has_l7_markers;

    let mut tcp_services = Vec::new();
    if let Some(tcp_builder) = collected.default_tcp {
        let port = tcp_builder.port.or(collected.container_port);
        let address = resolve_container_address(container, preferred_network, port)?;
        tcp_services.push(build_parsed_tcp_service(
            resolved_service.clone(),
            tcp_builder,
            collected.lb,
            address,
        ));
    }
    for (tcp_name, tcp_builder) in collected.named_tcp {
        let port = tcp_builder.port.or(collected.container_port);
        let address = resolve_container_address(container, preferred_network, port)?;
        tcp_services.push(build_parsed_tcp_service(
            tcp_name,
            tcp_builder,
            collected.lb,
            address,
        ));
    }

    let l7 = if emit_l7 {
        let address =
            resolve_container_address(container, preferred_network, collected.container_port)?;
        let mut parsed = build_parsed_l7_service(
            resolved_service,
            address,
            collected.slot_name,
            collected.slot_weight,
            collected.protocol,
            collected.lb,
            collected.hc_path,
            collected.hc_interval,
            collected.default_route,
            collected.multi_routes,
        )?;
        parsed.preserve_host = collected.preserve_host;
        parsed.upstream_host = collected.upstream_host;
        parsed.proxy_protocol_out = collected.proxy_protocol_out;
        if let Some(host) = collected.hc_host {
            parsed
                .health_check
                .get_or_insert_with(HealthCheckConfig::default)
                .host = Some(host);
        }
        Some(parsed)
    } else {
        None
    };

    Ok(Some(ParsedContainer { l7, tcp_services }))
}

#[allow(clippy::too_many_arguments)]
fn build_parsed_l7_service(
    service_name: String,
    address: String,
    slot_name: Option<String>,
    slot_weight: Option<u8>,
    protocol: Option<UpstreamProtocol>,
    lb: Option<LbAlgorithm>,
    hc_path: Option<String>,
    hc_interval: Option<ConfigDuration>,
    default_route: RouteLabelBuilder,
    multi_routes: BTreeMap<String, RouteLabelBuilder>,
) -> Result<ParsedL7Service, LabelParseError> {
    let health_check = if hc_path.is_some() || hc_interval.is_some() {
        let mut hc = HealthCheckConfig::default();
        if let Some(path) = hc_path {
            hc.path = path;
        }
        if let Some(interval) = hc_interval {
            hc.interval = interval;
        }
        Some(hc)
    } else {
        None
    };

    let mut routes = BTreeMap::new();
    let mut acme_domains = BTreeSet::new();

    if default_route.has_any_field && multi_routes.is_empty() {
        let (route, route_acme) = default_route.build(&service_name, None)?;
        acme_domains.extend(route_acme);
        routes.insert(service_name.clone(), route);
    } else {
        let defaults = default_route.has_any_field.then_some(&default_route);
        for (route_name, builder) in multi_routes {
            let (route, route_acme) = builder.build(&service_name, defaults)?;
            acme_domains.extend(route_acme);
            routes.insert(format!("{service_name}.{route_name}"), route);
        }
    }

    Ok(ParsedL7Service {
        preserve_host: None,
        upstream_host: None,
        service_name,
        slot_name: slot_name.unwrap_or_else(|| "default".to_owned()),
        slot_weight,
        protocol,
        lb,
        proxy_protocol_out: None,
        health_check,
        upstream: UpstreamConfig {
            address,
            weight: 1,
            max_conns: None,
        },
        routes,
        acme_domains,
    })
}

fn build_parsed_tcp_service(
    name: String,
    builder: TcpLabelBuilder,
    fallback_lb: Option<LbAlgorithm>,
    address: String,
) -> ParsedTcpService {
    ParsedTcpService {
        name,
        listener: builder.listener,
        mode: builder.mode.unwrap_or_default(),
        sni: builder.sni,
        lb: builder.lb.or(fallback_lb),
        upstream: UpstreamConfig {
            address,
            weight: 1,
            max_conns: None,
        },
        upstream_tls: UpstreamTlsConfig {
            enabled: builder.upstream_tls.unwrap_or(false),
            server_name: builder.upstream_tls_server_name,
            ca_pem: builder.upstream_tls_ca_pem,
            insecure_skip_verify: builder.upstream_tls_insecure_skip_verify.unwrap_or(false),
            postgres_direct: builder.upstream_tls_postgres_direct.unwrap_or(false),
            ..Default::default()
        },
        proxy_protocol_out: builder.proxy_protocol_out,
        require_tls: builder.require_tls,
        ip_filter_allow_lists: builder.ip_filter_allow_lists,
        ip_filter_deny_lists: builder.ip_filter_deny_lists,
    }
}

impl RouteLabelBuilder {
    fn build(
        self,
        service_name: &str,
        defaults: Option<&RouteLabelBuilder>,
    ) -> Result<(HttpRouteConfig, BTreeSet<String>), LabelParseError> {
        let mut route = HttpRouteConfig::for_service(service_name);
        route.hosts = if self.hosts.is_empty() {
            defaults.map_or_default(|d| d.hosts.clone())
        } else {
            self.hosts
        };
        route.paths = if self.paths.is_empty() {
            defaults.map_or_default(|d| d.paths.clone())
        } else {
            self.paths
        };
        route.methods = if self.methods.is_empty() {
            defaults.map_or_default(|d| d.methods.clone())
        } else {
            self.methods
        };
        if let Some(strip) = self
            .strip_prefix
            .or_else(|| defaults.and_then(|d| d.strip_prefix.clone()))
        {
            route.rewrite = Some(PathRewriteConfig {
                strip_prefix: Some(strip),
                ..PathRewriteConfig::default()
            });
        }
        route.priority = self
            .priority
            .or_else(|| defaults.and_then(|d| d.priority))
            .unwrap_or(0);
        route.rate_limit = self
            .rate_limit
            .or_else(|| defaults.and_then(|d| d.rate_limit.clone()))
            .filter(RateLimitDraft::is_set)
            .map(RateLimitDraft::into_config);
        route.max_body_bytes = self
            .max_body_bytes
            .or_else(|| defaults.and_then(|d| d.max_body_bytes));
        route.websocket = self
            .websocket
            .or_else(|| defaults.and_then(|d| d.websocket))
            .unwrap_or(true);
        let allow_lists = if self.ip_filter_allow_lists.is_empty() {
            defaults.map_or_default(|d| d.ip_filter_allow_lists.clone())
        } else {
            self.ip_filter_allow_lists
        };
        let deny_lists = if self.ip_filter_deny_lists.is_empty() {
            defaults.map_or_default(|d| d.ip_filter_deny_lists.clone())
        } else {
            self.ip_filter_deny_lists
        };
        if !allow_lists.is_empty() || !deny_lists.is_empty() {
            route.ip_filter = Some(IpFilterConfig {
                allow_lists,
                deny_lists,
                ..IpFilterConfig::default()
            });
        }

        let default_cors = defaults.and_then(|d| d.cors.as_ref());
        if let Some(cors_draft) = self.cors.as_ref().or(default_cors) {
            let cors = cors_draft.merge_into_config(default_cors);
            if cors.enabled {
                let mut issues = Vec::new();
                validate_cors_policy("cors", &cors, &mut issues);
                if let Some(issue) = issues.into_iter().next() {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: issue.path,
                        reason: issue.message,
                    });
                }
            }
            route.cors = Some(cors);
        }

        let default_compression = defaults.and_then(|d| d.compression.as_ref());
        if let Some(draft) = self.compression.as_ref().or(default_compression) {
            let compression = draft.merge_into_config(default_compression);
            let mut issues = Vec::new();
            validate_compression_policy("compression", &compression, &mut issues);
            if let Some(issue) = issues.into_iter().next() {
                return Err(LabelParseError::InvalidLabelValue {
                    label: issue.path,
                    reason: issue.message,
                });
            }
            route.compression = Some(compression);
        }

        let tls = self.tls.or_else(|| defaults.and_then(|d| d.tls));
        let acme = self.acme.or_else(|| defaults.and_then(|d| d.acme));
        let mut acme_domains = BTreeSet::new();
        if acme == Some(true) && tls != Some(false) {
            for host in &route.hosts {
                if host != "*" {
                    acme_domains.insert(host.clone());
                }
            }
        }

        Ok((route, acme_domains))
    }
}

fn is_route_field(field: &str) -> bool {
    matches!(
        field,
        "host"
            | "hosts"
            | "path"
            | "paths"
            | "methods"
            | "strip_prefix"
            | "priority"
            | "tls"
            | "acme"
            | "ratelimit.per_second"
            | "ratelimit.per_minute"
            | "ratelimit.per_hour"
            | "ratelimit.per_day"
            | "cors.enabled"
            | "cors.allow_origins"
            | "cors.allow_methods"
            | "cors.allow_headers"
            | "cors.expose_headers"
            | "cors.allow_credentials"
            | "cors.max_age"
            | "cors.allow_private_network"
            | "compression.enabled"
            | "compression.algorithms"
            | "compression.min_bytes"
            | "compression.gzip_level"
            | "compression.brotli_quality"
            | "compression.zstd_level"
            | "compression.exclude_content_types"
            | "max_body"
            | "websocket"
            | "ip_filter.allow_lists"
            | "ip_filter.deny_lists"
    )
}

#[expect(clippy::too_many_lines, reason = "declarative route label dispatch")]
fn apply_route_label(
    builder: &mut RouteLabelBuilder,
    full_key: &str,
    field: &str,
    raw_val: &str,
) -> Result<(), LabelParseError> {
    builder.has_any_field = true;
    match field {
        "host" | "hosts" => {
            let hosts = parse_csv(raw_val);
            for host in &hosts {
                if !is_valid_host_pattern(host) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid host pattern '{host}'"),
                    });
                }
            }
            builder.hosts.extend(hosts);
        }
        "path" | "paths" => {
            let paths = parse_csv(raw_val);
            for path in &paths {
                if !is_valid_route_path(path) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid route path '{path}' (must start with '/')"),
                    });
                }
            }
            builder.paths.extend(paths);
        }
        "methods" => {
            let methods = parse_csv(raw_val);
            for method in &methods {
                if !is_valid_http_method(method) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid HTTP method '{method}'"),
                    });
                }
                builder.methods.push(method.to_ascii_uppercase());
            }
        }
        "strip_prefix" => {
            let prefix = parse_non_empty(full_key, raw_val)?;
            if !prefix.starts_with('/') {
                return Err(LabelParseError::InvalidLabelValue {
                    label: full_key.to_owned(),
                    reason: "strip_prefix must start with '/'".to_owned(),
                });
            }
            builder.strip_prefix = Some(prefix);
        }
        "priority" => {
            builder.priority = Some(parse_int(full_key, raw_val)?);
        }
        "tls" => {
            builder.tls = Some(parse_bool(full_key, raw_val)?);
        }
        "acme" => {
            builder.acme = Some(parse_bool(full_key, raw_val)?);
        }
        "ratelimit.per_second"
        | "ratelimit.per_minute"
        | "ratelimit.per_hour"
        | "ratelimit.per_day" => {
            apply_route_ratelimit(builder, full_key, field, raw_val)?;
        }
        "compression.enabled"
        | "compression.algorithms"
        | "compression.min_bytes"
        | "compression.gzip_level"
        | "compression.brotli_quality"
        | "compression.zstd_level"
        | "compression.exclude_content_types" => {
            apply_route_compression(builder, full_key, field, raw_val)?;
        }
        "cors.enabled"
        | "cors.allow_origins"
        | "cors.allow_methods"
        | "cors.allow_headers"
        | "cors.expose_headers"
        | "cors.allow_credentials"
        | "cors.max_age"
        | "cors.allow_private_network" => {
            apply_route_cors(builder, full_key, field, raw_val)?;
        }
        "max_body" => {
            builder.max_body_bytes = Some(parse_byte_size(full_key, raw_val)?);
        }
        "websocket" => {
            builder.websocket = Some(parse_bool(full_key, raw_val)?);
        }
        "ip_filter.allow_lists" => {
            builder
                .ip_filter_allow_lists
                .extend(parse_ip_list_names(full_key, raw_val)?);
        }
        "ip_filter.deny_lists" => {
            builder
                .ip_filter_deny_lists
                .extend(parse_ip_list_names(full_key, raw_val)?);
        }
        _ => {
            debug!(label = %full_key, "ignoring unrecognized docker http route label");
        }
    }
    Ok(())
}

fn apply_route_ratelimit(
    builder: &mut RouteLabelBuilder,
    full_key: &str,
    field: &str,
    raw_val: &str,
) -> Result<(), LabelParseError> {
    let v = parse_positive_u32(full_key, raw_val)?;
    let rl = builder
        .rate_limit
        .get_or_insert_with(RateLimitDraft::default);
    match field {
        "ratelimit.per_second" => rl.second = Some(v),
        "ratelimit.per_minute" => rl.minute = Some(v),
        "ratelimit.per_hour" => rl.hour = Some(v),
        "ratelimit.per_day" => rl.day = Some(v),
        _ => {}
    }
    Ok(())
}

fn apply_route_cors(
    builder: &mut RouteLabelBuilder,
    full_key: &str,
    field: &str,
    raw_val: &str,
) -> Result<(), LabelParseError> {
    let cors = builder.cors.get_or_insert_with(CorsLabelDraft::default);
    match field {
        "cors.enabled" => cors.enabled = Some(parse_bool(full_key, raw_val)?),
        "cors.allow_origins" => {
            let origins = parse_csv(raw_val);
            for origin in &origins {
                if !is_valid_cors_origin_pattern(origin) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid CORS origin pattern '{origin}'"),
                    });
                }
            }
            cors.allow_origins.extend(origins);
        }
        "cors.allow_methods" => {
            let methods = parse_csv(raw_val);
            for method in &methods {
                if !is_valid_http_method(method) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid HTTP method '{method}'"),
                    });
                }
                cors.allow_methods.push(method.to_ascii_uppercase());
            }
        }
        "cors.allow_headers" => {
            let headers = parse_csv(raw_val);
            for header in &headers {
                if header != "*" && !is_valid_http_header_name(header) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid HTTP header name '{header}'"),
                    });
                }
            }
            cors.allow_headers.extend(headers);
        }
        "cors.expose_headers" => {
            let headers = parse_csv(raw_val);
            for header in &headers {
                if !is_valid_http_header_name(header) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid HTTP header name '{header}'"),
                    });
                }
            }
            cors.expose_headers.extend(headers);
        }
        "cors.allow_credentials" => {
            cors.allow_credentials = Some(parse_bool(full_key, raw_val)?);
        }
        "cors.max_age" => {
            cors.max_age = Some(parse_non_negative_duration(full_key, raw_val)?);
        }
        "cors.allow_private_network" => {
            cors.allow_private_network = Some(parse_bool(full_key, raw_val)?);
        }
        _ => {}
    }
    Ok(())
}

fn apply_route_compression(
    builder: &mut RouteLabelBuilder,
    full_key: &str,
    field: &str,
    raw_val: &str,
) -> Result<(), LabelParseError> {
    let draft = builder
        .compression
        .get_or_insert_with(CompressionLabelDraft::default);
    match field {
        "compression.enabled" => draft.enabled = Some(parse_bool(full_key, raw_val)?),
        "compression.algorithms" => {
            let mut algorithms = Vec::new();
            for token in parse_csv(raw_val) {
                let alg = match token.to_ascii_lowercase().as_str() {
                    "zstd" => CompressionAlgorithm::Zstd,
                    "br" | "brotli" => CompressionAlgorithm::Br,
                    "gzip" => CompressionAlgorithm::Gzip,
                    _ => {
                        return Err(LabelParseError::InvalidLabelValue {
                            label: full_key.to_owned(),
                            reason: format!("unsupported compression algorithm '{token}'"),
                        });
                    }
                };
                if algorithms.contains(&alg) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("duplicate compression algorithm '{token}'"),
                    });
                }
                algorithms.push(alg);
            }
            if algorithms.is_empty() {
                return Err(LabelParseError::InvalidLabelValue {
                    label: full_key.to_owned(),
                    reason: "algorithms cannot be empty".to_owned(),
                });
            }
            draft.algorithms = algorithms;
            draft.algorithms_set = true;
        }
        "compression.min_bytes" => draft.min_bytes = Some(parse_int(full_key, raw_val)?),
        "compression.gzip_level" => draft.gzip_level = Some(parse_int(full_key, raw_val)?),
        "compression.brotli_quality" => {
            draft.brotli_quality = Some(parse_int(full_key, raw_val)?);
        }
        "compression.zstd_level" => {
            draft.zstd_level = Some(match raw_val.trim().to_ascii_lowercase().as_str() {
                "fastest" => ZstdLevel::Fastest,
                "default" => ZstdLevel::Default,
                "better" => ZstdLevel::Better,
                _ => {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("unsupported zstd_level '{raw_val}'"),
                    });
                }
            });
        }
        "compression.exclude_content_types" => {
            draft.exclude_content_types.extend(parse_csv(raw_val));
        }
        _ => {}
    }
    Ok(())
}

fn is_tcp_field(field: &str) -> bool {
    matches!(
        field,
        "mode"
            | "listener"
            | "sni"
            | "upstream_tls"
            | "upstream_tls.server_name"
            | "upstream_tls.ca_pem"
            | "upstream_tls.insecure_skip_verify"
            | "upstream_tls.postgres_direct"
            | "proxy_protocol_out"
            | "require_tls"
            | "port"
            | "lb"
            | "ip_filter.allow_lists"
            | "ip_filter.deny_lists"
    )
}

fn apply_tcp_label(
    builder: &mut TcpLabelBuilder,
    full_key: &str,
    field: &str,
    raw_val: &str,
) -> Result<(), LabelParseError> {
    match field {
        "mode" => {
            builder.mode = Some(parse_tcp_mode(full_key, raw_val)?);
        }
        "listener" => {
            builder.listener = Some(parse_non_empty(full_key, raw_val)?);
        }
        "sni" => {
            let snis = parse_csv(raw_val);
            for sni in &snis {
                if !is_valid_host_pattern(sni) {
                    return Err(LabelParseError::InvalidLabelValue {
                        label: full_key.to_owned(),
                        reason: format!("invalid SNI pattern '{sni}'"),
                    });
                }
            }
            builder.sni.extend(snis);
        }
        "upstream_tls" => {
            builder.upstream_tls = Some(parse_bool(full_key, raw_val)?);
        }
        "upstream_tls.server_name" => {
            builder.upstream_tls_server_name = Some(parse_non_empty(full_key, raw_val)?);
        }
        "upstream_tls.ca_pem" => {
            builder.upstream_tls_ca_pem = Some(parse_non_empty(full_key, raw_val)?.into());
        }
        "upstream_tls.insecure_skip_verify" => {
            builder.upstream_tls_insecure_skip_verify = Some(parse_bool(full_key, raw_val)?);
        }
        "upstream_tls.postgres_direct" => {
            builder.upstream_tls_postgres_direct = Some(parse_bool(full_key, raw_val)?);
        }
        "proxy_protocol_out" => {
            builder.proxy_protocol_out = Some(parse_proxy_protocol_version(full_key, raw_val)?);
        }
        "require_tls" => {
            builder.require_tls = Some(parse_bool(full_key, raw_val)?);
        }
        "port" => {
            builder.port = Some(parse_port(full_key, raw_val)?);
        }
        "lb" => {
            builder.lb = Some(parse_lb_algorithm(full_key, raw_val)?);
        }
        "ip_filter.allow_lists" => {
            builder
                .ip_filter_allow_lists
                .extend(parse_ip_list_names(full_key, raw_val)?);
        }
        "ip_filter.deny_lists" => {
            builder
                .ip_filter_deny_lists
                .extend(parse_ip_list_names(full_key, raw_val)?);
        }
        _ => {
            debug!(label = %full_key, "ignoring unrecognized docker tcp label");
        }
    }
    Ok(())
}

fn resolve_container_address(
    container: &ContainerSummary,
    preferred_network: Option<&str>,
    explicit_port: Option<u16>,
) -> Result<String, LabelParseError> {
    let target_port = explicit_port.or_else(|| first_exposed_port(container));

    if let Some(port) = target_port
        && let Some(ip) = resolve_container_ip(container, preferred_network)
    {
        return Ok(format_host_port(&ip, port));
    }

    if let Some((host_ip, host_port)) = resolve_published_host_port(container, explicit_port) {
        return Ok(format_host_port(&host_ip, host_port));
    }

    Err(LabelParseError::UnresolvableEndpoint(
        "no container network IP with target port or published host port available".to_owned(),
    ))
}

fn resolve_container_ip(
    container: &ContainerSummary,
    preferred_network: Option<&str>,
) -> Option<String> {
    let networks = container
        .network_settings
        .as_ref()
        .and_then(|ns| ns.networks.as_ref())?;

    if let Some(net_name) = preferred_network
        && let Some(endpoint) = networks.get(net_name)
        && let Some(ip) = endpoint_ip(endpoint)
    {
        return Some(ip);
    }

    if let Some(bridge) = networks.get("bridge")
        && let Some(ip) = endpoint_ip(bridge)
    {
        return Some(ip);
    }

    let mut ordered_nets: Vec<(&str, &bollard::models::EndpointSettings)> =
        networks.iter().map(|(k, v)| (k.as_str(), v)).collect();
    ordered_nets.sort_by(|a, b| a.0.cmp(b.0));

    ordered_nets
        .into_iter()
        .find_map(|(_, endpoint)| endpoint_ip(endpoint))
}

fn endpoint_ip(endpoint: &bollard::models::EndpointSettings) -> Option<String> {
    if let Some(ip) = endpoint.ip_address.as_deref().map(str::trim)
        && !ip.is_empty()
    {
        return Some(ip.to_owned());
    }
    if let Some(ip6) = endpoint.global_ipv6_address.as_deref().map(str::trim)
        && !ip6.is_empty()
    {
        return Some(ip6.to_owned());
    }
    None
}

fn first_exposed_port(container: &ContainerSummary) -> Option<u16> {
    let ports = container.ports.as_deref()?;
    ports
        .iter()
        .find(|p| p.private_port > 0 && !matches!(p.typ, Some(PortSummaryTypeEnum::UDP)))
        .or_else(|| ports.iter().find(|p| p.private_port > 0))
        .map(|p| p.private_port)
}

fn resolve_published_host_port(
    container: &ContainerSummary,
    explicit_port: Option<u16>,
) -> Option<(String, u16)> {
    let ports = container.ports.as_deref()?;
    let matching = if let Some(target) = explicit_port {
        ports
            .iter()
            .find(|p| p.private_port == target && p.public_port.is_some())
    } else {
        ports
            .iter()
            .find(|p| p.public_port.is_some() && !matches!(p.typ, Some(PortSummaryTypeEnum::UDP)))
            .or_else(|| ports.iter().find(|p| p.public_port.is_some()))
    }?;

    let public_port = matching.public_port.filter(|&p| p > 0)?;
    let host_ip = match matching.ip.as_deref().map(str::trim) {
        Some(ip) if !ip.is_empty() && ip != "0.0.0.0" && ip != "::" => ip.to_owned(),
        _ => "127.0.0.1".to_owned(),
    };
    Some((host_ip, public_port))
}

fn format_host_port(ip: &str, port: u16) -> String {
    if let Ok(IpAddr::V6(v6)) = ip.parse::<IpAddr>() {
        format!("[{v6}]:{port}")
    } else if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn is_container_running(container: &ContainerSummary) -> bool {
    match container.state {
        None | Some(ContainerSummaryStateEnum::RUNNING) => true,
        Some(_) => false,
    }
}

fn default_service_name(
    container: &ContainerSummary,
    labels: &HashMap<String, String>,
) -> Option<String> {
    if let Some(compose_svc) = labels
        .get("com.docker.compose.service")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(compose_svc.to_owned());
    }
    if let Some(name) = container
        .names
        .as_deref()
        .and_then(|names| names.first())
        .map(|n| n.trim_start_matches('/').trim())
        .filter(|n| !n.is_empty())
    {
        return Some(name.to_owned());
    }
    container
        .id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| id.chars().take(12).collect())
}

fn container_sort_key(container: &ContainerSummary) -> String {
    container
        .names
        .as_deref()
        .and_then(|n| n.first())
        .map(|n| n.trim_start_matches('/').to_owned())
        .or_else(|| container.id.clone())
        .unwrap_or_default()
}

fn container_display_name(container: &ContainerSummary) -> String {
    container
        .names
        .as_deref()
        .and_then(|n| n.first())
        .map(|n| n.trim_start_matches('/').to_owned())
        .or_else(|| {
            container
                .id
                .as_deref()
                .map(|id| id.chars().take(12).collect())
        })
        .unwrap_or_else(|| "<unknown>".to_owned())
}

fn normalized_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        "vaelway".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_ip_list_names(label: &str, raw: &str) -> Result<Vec<String>, LabelParseError> {
    let lists = parse_csv(raw);
    if lists.is_empty() {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "list names cannot be empty".to_owned(),
        });
    }
    for name in &lists {
        if !is_valid_ip_list_name(name) {
            return Err(LabelParseError::InvalidLabelValue {
                label: label.to_owned(),
                reason: format!("invalid ip_list name '{name}'"),
            });
        }
    }
    Ok(lists)
}

fn parse_non_empty(label: &str, raw: &str) -> Result<String, LabelParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "value cannot be empty".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn parse_bool(label: &str, raw: &str) -> Result<bool, LabelParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: format!("expected boolean, got '{raw}'"),
        }),
    }
}

fn parse_int<T: std::str::FromStr>(label: &str, raw: &str) -> Result<T, LabelParseError> {
    raw.trim()
        .parse::<T>()
        .map_err(|_| LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: format!("invalid integer '{raw}'"),
        })
}

fn parse_positive_u32(label: &str, raw: &str) -> Result<u32, LabelParseError> {
    let v: u32 = parse_int(label, raw)?;
    if v == 0 {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "value must be >= 1".to_owned(),
        });
    }
    Ok(v)
}

fn parse_port(label: &str, raw: &str) -> Result<u16, LabelParseError> {
    let port: u16 = parse_int(label, raw)?;
    if port == 0 {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "port must be in 1..=65535".to_owned(),
        });
    }
    Ok(port)
}

fn parse_upstream_protocol(label: &str, raw: &str) -> Result<UpstreamProtocol, LabelParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http1" | "http" => Ok(UpstreamProtocol::Http1),
        "h2c" => Ok(UpstreamProtocol::H2c),
        "grpc" => Ok(UpstreamProtocol::Grpc),
        "https" => Ok(UpstreamProtocol::Https),
        _ => Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: format!("unsupported protocol '{raw}' (expected http1, h2c, grpc, or https)"),
        }),
    }
}

fn parse_proxy_protocol_version(
    label: &str,
    raw: &str,
) -> Result<ProxyProtocolVersion, LabelParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "v1" => Ok(ProxyProtocolVersion::V1),
        "v2" => Ok(ProxyProtocolVersion::V2),
        _ => Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: format!("unsupported proxy_protocol_out '{raw}' (expected v1 or v2)"),
        }),
    }
}

fn parse_lb_algorithm(label: &str, raw: &str) -> Result<LbAlgorithm, LabelParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "round_robin" | "roundrobin" => Ok(LbAlgorithm::RoundRobin),
        "weighted" => Ok(LbAlgorithm::Weighted),
        "least_conn" | "leastconn" => Ok(LbAlgorithm::LeastConn),
        "ip_hash" | "iphash" => Ok(LbAlgorithm::IpHash),
        _ => Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: format!(
                "unsupported lb algorithm '{raw}' (expected round_robin, weighted, least_conn, or ip_hash)"
            ),
        }),
    }
}

fn parse_tcp_mode(label: &str, raw: &str) -> Result<TcpTlsMode, LabelParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(TcpTlsMode::Tcp),
        "raw_tls" | "rawtls" => Ok(TcpTlsMode::RawTls),
        "redis" => Ok(TcpTlsMode::Redis),
        "sni_passthrough" | "snipassthrough" => Ok(TcpTlsMode::SniPassthrough),
        "postgres" | "postgresql" => Ok(TcpTlsMode::Postgres),
        "mysql" => Ok(TcpTlsMode::Mysql),
        _ => Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: format!(
                "unsupported tcp mode '{raw}' (expected postgres, mysql, redis, raw_tls, sni_passthrough, or tcp)"
            ),
        }),
    }
}

fn parse_duration(label: &str, raw: &str) -> Result<ConfigDuration, LabelParseError> {
    let parsed = parse_non_negative_duration(label, raw)?;
    if parsed.as_duration().is_zero() {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "duration must be > 0".to_owned(),
        });
    }
    Ok(parsed)
}

fn parse_non_negative_duration(label: &str, raw: &str) -> Result<ConfigDuration, LabelParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "duration cannot be empty".to_owned(),
        });
    }
    serde_json::from_value(serde_json::Value::String(trimmed.to_owned())).map_err(|err| {
        LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: err.to_string(),
        }
    })
}

fn parse_byte_size(label: &str, raw: &str) -> Result<ConfigByteSize, LabelParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: "byte size cannot be empty".to_owned(),
        });
    }
    serde_json::from_value(serde_json::Value::String(trimmed.to_owned())).map_err(|err| {
        LabelParseError::InvalidLabelValue {
            label: label.to_owned(),
            reason: err.to_string(),
        }
    })
}

fn parse_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn is_valid_host_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.chars().any(|c| c.is_whitespace() || c.is_control())
        || pattern.contains('/')
        || pattern.contains('\\')
    {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        return !rest.is_empty() && !rest.contains('*') && !rest.starts_with('.');
    }
    !pattern.contains('*')
}

fn is_valid_route_path(pattern: &str) -> bool {
    if pattern.is_empty()
        || !pattern.starts_with('/')
        || pattern.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let mut depth: i32 = 0;
    for ch in pattern.chars() {
        match ch {
            '{' => {
                depth += 1;
                if depth > 1 {
                    return false;
                }
            }
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn is_valid_http_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use bollard::models::{ContainerSummaryNetworkSettings, EndpointSettings, PortSummary};

    use super::*;

    fn make_container(
        id: &str,
        name: &str,
        labels: Vec<(&str, &str)>,
        networks: Vec<(&str, &str)>,
        ports: Vec<PortSummary>,
    ) -> ContainerSummary {
        let label_map: HashMap<String, String> = labels
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let net_map: HashMap<String, EndpointSettings> = networks
            .into_iter()
            .map(|(net, ip)| {
                (
                    net.to_owned(),
                    EndpointSettings {
                        ip_address: Some(ip.to_owned()),
                        ..Default::default()
                    },
                )
            })
            .collect();
        ContainerSummary {
            id: Some(id.to_owned()),
            names: Some(vec![format!("/{name}")]),
            state: Some(ContainerSummaryStateEnum::RUNNING),
            labels: Some(label_map),
            ports: Some(ports),
            network_settings: Some(ContainerSummaryNetworkSettings {
                networks: Some(net_map),
            }),
            ..Default::default()
        }
    }

    fn tcp_port(private_port: u16, public_port: Option<u16>) -> PortSummary {
        PortSummary {
            ip: public_port.map(|_| "0.0.0.0".to_owned()),
            private_port,
            public_port,
            typ: Some(PortSummaryTypeEnum::TCP),
        }
    }

    #[test]
    fn single_route_and_resilience_labels() {
        let container = make_container(
            "abc123def456",
            "api-1",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.port", "8080"),
                ("vaelway.protocol", "h2c"),
                ("vaelway.lb", "least_conn"),
                ("vaelway.hosts", "api.example.com, *.api.local"),
                ("vaelway.path", "/api/{*rest}"),
                ("vaelway.methods", "get, post"),
                ("vaelway.strip_prefix", "/api"),
                ("vaelway.priority", "100"),
                ("vaelway.tls", "true"),
                ("vaelway.acme", "true"),
                ("vaelway.healthcheck.path", "/healthz"),
                ("vaelway.healthcheck.interval", "15s"),
                ("vaelway.ratelimit.per_second", "50"),
                ("vaelway.max_body", "10mb"),
            ],
            vec![("bridge", "172.17.0.2"), ("proxy_net", "10.10.0.5")],
            vec![tcp_port(8080, Some(18080))],
        );

        let cfg = DockerProviderConfig {
            network: Some("proxy_net".to_owned()),
            ..DockerProviderConfig::default()
        };
        let patch = parse_containers(&[container], &cfg);
        assert_eq!(patch.source_name, "docker");
        assert_eq!(patch.priority, 200);

        let svc = &patch.services["api"];
        assert_eq!(svc.protocol, UpstreamProtocol::H2c);
        assert_eq!(svc.lb, LbAlgorithm::LeastConn);
        assert_eq!(svc.slots["default"].weight, 100);
        assert_eq!(svc.slots["default"].upstreams[0].address, "10.10.0.5:8080");
        let hc = svc.health_check.as_ref().expect("health_check");
        assert_eq!(hc.path, "/healthz");
        assert_eq!(hc.interval, ConfigDuration::from_secs(15));

        let route = &patch.routes["api"];
        assert_eq!(route.service, "api");
        assert_eq!(route.hosts, vec!["api.example.com", "*.api.local"]);
        assert_eq!(route.paths, vec!["/api/{*rest}"]);
        assert_eq!(route.methods, vec!["GET", "POST"]);
        assert_eq!(
            route
                .rewrite
                .as_ref()
                .and_then(|r| r.strip_prefix.as_deref()),
            Some("/api")
        );
        assert_eq!(route.priority, 100);
        assert_eq!(
            route.rate_limit.as_ref().and_then(|rl| rl.per_second),
            Some(50)
        );
        assert_eq!(
            route.max_body_bytes,
            Some(ConfigByteSize::from_bytes(10_000_000))
        );
        assert_eq!(
            patch.acme_domains,
            vec!["*.api.local".to_owned(), "api.example.com".to_owned()]
        );
    }

    #[test]
    fn multi_route_labels_produce_distinct_routes() {
        let container = make_container(
            "c1",
            "web",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "web"),
                ("vaelway.http.public.hosts", "app.example.com"),
                ("vaelway.http.public.paths", "/"),
                ("vaelway.http.public.tls", "true"),
                ("vaelway.http.public.acme", "true"),
                ("vaelway.http.metrics.hosts", "metrics.internal"),
                ("vaelway.http.metrics.paths", "/metrics"),
                ("vaelway.http.metrics.priority", "200"),
                ("vaelway.http.metrics.ratelimit.per_second", "10"),
                ("vaelway.http.metrics.max_body", "64kib"),
            ],
            vec![("bridge", "172.17.0.10")],
            vec![tcp_port(3000, None)],
        );

        let patch = parse_containers(&[container], &DockerProviderConfig::default());
        assert_eq!(patch.routes.len(), 2);
        assert_eq!(patch.routes["web.public"].hosts, vec!["app.example.com"]);
        assert_eq!(patch.routes["web.public"].paths, vec!["/"]);
        assert_eq!(patch.routes["web.metrics"].hosts, vec!["metrics.internal"]);
        assert_eq!(patch.routes["web.metrics"].priority, 200);
        assert_eq!(
            patch.routes["web.metrics"]
                .rate_limit
                .as_ref()
                .and_then(|rl| rl.per_second),
            Some(10)
        );
        assert_eq!(
            patch.routes["web.metrics"].max_body_bytes,
            Some(ConfigByteSize::from_bytes(64 * 1024))
        );
        assert_eq!(patch.acme_domains, vec!["app.example.com".to_owned()]);
    }

    #[test]
    fn blue_green_multi_container_aggregation() {
        let blue1 = make_container(
            "b1",
            "api-blue-1",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.slot", "blue"),
                ("vaelway.weight", "100"),
                ("vaelway.host", "api.example.com"),
            ],
            vec![("bridge", "172.18.0.2")],
            vec![tcp_port(8080, None)],
        );
        let blue2 = make_container(
            "b2",
            "api-blue-2",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.slot", "blue"),
                ("vaelway.weight", "100"),
                ("vaelway.host", "api.example.com"),
            ],
            vec![("bridge", "172.18.0.3")],
            vec![tcp_port(8080, None)],
        );
        let green1 = make_container(
            "g1",
            "api-green-1",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.slot", "green"),
                ("vaelway.weight", "0"),
                ("vaelway.host", "api.example.com"),
            ],
            vec![("bridge", "172.18.0.4")],
            vec![tcp_port(8080, None)],
        );
        let green2 = make_container(
            "g2",
            "api-green-2",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.slot", "green"),
                ("vaelway.host", "api.example.com"),
            ],
            vec![("bridge", "172.18.0.5")],
            vec![tcp_port(8080, None)],
        );

        let patch = parse_containers(
            &[green2, blue1, green1, blue2],
            &DockerProviderConfig::default(),
        );
        assert_eq!(patch.services.len(), 1);
        assert_eq!(patch.routes.len(), 1);

        let svc = &patch.services["api"];
        assert_eq!(svc.slots.len(), 2);
        assert_eq!(svc.slots["blue"].weight, 100);
        assert_eq!(
            svc.slots["blue"]
                .upstreams
                .iter()
                .map(|u| u.address.as_str())
                .collect::<Vec<_>>(),
            vec!["172.18.0.2:8080", "172.18.0.3:8080"]
        );
        assert_eq!(svc.slots["green"].weight, 0);
        assert_eq!(
            svc.slots["green"]
                .upstreams
                .iter()
                .map(|u| u.address.as_str())
                .collect::<Vec<_>>(),
            vec!["172.18.0.4:8080", "172.18.0.5:8080"]
        );
    }

    #[test]
    fn unknown_tcp_upstream_tls_labels_do_not_create_services() {
        let container = make_container(
            "db",
            "db",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.tcp.port", "5432"),
                ("vaelway.tcp.upstream_tls.unknown", "foo"),
                ("vaelway.tcp.upstream_tls.enabled", "true"),
                ("vaelway.tcp.other.upstream_tls.unknown", "foo"),
            ],
            vec![("bridge", "172.19.0.8")],
            vec![],
        );
        let patch = parse_containers(&[container], &DockerProviderConfig::default());
        assert_eq!(patch.tcp_services.len(), 1);
        assert!(patch.tcp_services.contains_key("db"));
        assert!(!patch.tcp_services["db"].upstream_tls.enabled);
    }

    #[test]
    fn tcp_upstream_tls_details_default_and_named() {
        let container = make_container(
            "db",
            "db",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.tcp.port", "5432"),
                ("vaelway.tcp.upstream_tls", "true"),
                ("vaelway.tcp.upstream_tls.server_name", "db.example.com"),
                ("vaelway.tcp.upstream_tls.ca_pem", "/ca.pem"),
                ("vaelway.tcp.upstream_tls.insecure_skip_verify", "true"),
                ("vaelway.tcp.upstream_tls.postgres_direct", "true"),
                ("vaelway.tcp.other.port", "5433"),
                ("vaelway.tcp.other.upstream_tls", "true"),
                (
                    "vaelway.tcp.other.upstream_tls.server_name",
                    "other.example.com",
                ),
                ("vaelway.tcp.other.upstream_tls.ca_pem", "/other.pem"),
                (
                    "vaelway.tcp.other.upstream_tls.insecure_skip_verify",
                    "false",
                ),
                ("vaelway.tcp.other.upstream_tls.postgres_direct", "false"),
            ],
            vec![("bridge", "172.19.0.8")],
            vec![],
        );
        let patch = parse_containers(&[container], &DockerProviderConfig::default());
        let tls = &patch.tcp_services["db"].upstream_tls;
        assert!(tls.enabled && tls.insecure_skip_verify && tls.postgres_direct);
        assert_eq!(tls.server_name.as_deref(), Some("db.example.com"));
        assert_eq!(tls.ca_pem.as_deref(), Some(std::path::Path::new("/ca.pem")));
        let tls = &patch.tcp_services["other"].upstream_tls;
        assert!(tls.enabled && !tls.insecure_skip_verify && !tls.postgres_direct);
        assert_eq!(tls.server_name.as_deref(), Some("other.example.com"));
        assert_eq!(
            tls.ca_pem.as_deref(),
            Some(std::path::Path::new("/other.pem"))
        );
    }

    #[test]
    fn tcp_postgres_mysql_redis_labels_and_published_port_fallback() {
        let pg = make_container(
            "pg1",
            "postgres",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "pg_primary"),
                ("vaelway.tcp.mode", "postgres"),
                ("vaelway.tcp.listener", "pg_tls"),
                ("vaelway.tcp.sni", "db.example.com"),
                ("vaelway.tcp.upstream_tls", "false"),
                ("vaelway.tcp.require_tls", "true"),
                ("vaelway.tcp.port", "5432"),
            ],
            vec![],
            vec![tcp_port(5432, Some(15432))],
        );
        let multi = make_container(
            "db_multi",
            "db-bundle",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.tcp.mysql.mode", "mysql"),
                ("vaelway.tcp.mysql.listener", "mysql_tls"),
                ("vaelway.tcp.mysql.port", "3306"),
                ("vaelway.tcp.mysql.require_tls", "false"),
                ("vaelway.tcp.redis.mode", "redis"),
                ("vaelway.tcp.redis.listener", "redis_tls"),
                ("vaelway.tcp.redis.port", "6379"),
                ("vaelway.tcp.redis.upstream_tls", "true"),
            ],
            vec![("bridge", "172.19.0.8")],
            vec![],
        );

        let patch = parse_containers(&[pg, multi], &DockerProviderConfig::default());
        assert!(patch.services.is_empty());
        assert_eq!(patch.tcp_services.len(), 3);

        let pg_cfg = &patch.tcp_services["pg_primary"];
        assert_eq!(pg_cfg.mode, TcpTlsMode::Postgres);
        assert_eq!(pg_cfg.listener, "pg_tls");
        assert_eq!(pg_cfg.sni, vec!["db.example.com"]);
        assert!(!pg_cfg.upstream_tls.enabled);
        assert!(pg_cfg.require_tls);
        assert_eq!(pg_cfg.upstreams[0].address, "127.0.0.1:15432");

        let mysql_cfg = &patch.tcp_services["mysql"];
        assert_eq!(mysql_cfg.mode, TcpTlsMode::Mysql);
        assert_eq!(mysql_cfg.listener, "mysql_tls");
        assert!(!mysql_cfg.require_tls);
        assert_eq!(mysql_cfg.upstreams[0].address, "172.19.0.8:3306");

        let redis_cfg = &patch.tcp_services["redis"];
        assert_eq!(redis_cfg.mode, TcpTlsMode::Redis);
        assert!(redis_cfg.upstream_tls.enabled);
        assert_eq!(redis_cfg.upstreams[0].address, "172.19.0.8:6379");
    }

    #[test]
    fn exposed_by_default_and_custom_prefix() {
        let implicit = make_container(
            "i1",
            "implicit",
            vec![("custom.host", "implicit.local")],
            vec![("bridge", "172.17.0.11")],
            vec![tcp_port(80, None)],
        );
        let opted_out = make_container(
            "o1",
            "opted-out",
            vec![("custom.enable", "false"), ("custom.host", "hidden.local")],
            vec![("bridge", "172.17.0.12")],
            vec![tcp_port(80, None)],
        );

        let cfg = DockerProviderConfig {
            label_prefix: "custom".to_owned(),
            exposed_by_default: true,
            ..DockerProviderConfig::default()
        };
        let patch = parse_containers(&[implicit, opted_out], &cfg);
        assert_eq!(patch.services.len(), 1);
        assert!(patch.services.contains_key("implicit"));
        assert!(!patch.services.contains_key("opted-out"));
    }

    #[test]
    fn invalid_labels_skip_only_bad_container() {
        let bad_port = make_container(
            "bad1",
            "bad-port",
            vec![("vaelway.enable", "true"), ("vaelway.port", "not_a_port")],
            vec![("bridge", "172.17.0.20")],
            vec![],
        );
        let bad_weight = make_container(
            "bad2",
            "bad-weight",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.weight", "150"),
                ("vaelway.port", "8080"),
            ],
            vec![("bridge", "172.17.0.21")],
            vec![],
        );
        let healthy = make_container(
            "ok1",
            "healthy-api",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "healthy"),
                ("vaelway.host", "ok.example.com"),
            ],
            vec![("bridge", "172.17.0.22")],
            vec![tcp_port(8080, None)],
        );

        let patch = parse_containers(
            &[bad_port, bad_weight, healthy],
            &DockerProviderConfig::default(),
        );
        assert_eq!(patch.services.len(), 1);
        assert!(patch.services.contains_key("healthy"));
        assert_eq!(patch.routes["healthy"].hosts, vec!["ok.example.com"]);
    }

    #[test]
    fn container_network_label_overrides_provider_network() {
        let container = make_container(
            "n1",
            "net-override",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "svc"),
                ("vaelway.network", "app_net"),
            ],
            vec![
                ("bridge", "172.17.0.30"),
                ("proxy_net", "10.0.1.30"),
                ("app_net", "10.0.2.30"),
            ],
            vec![tcp_port(9000, None)],
        );

        let cfg = DockerProviderConfig {
            network: Some("proxy_net".to_owned()),
            ..DockerProviderConfig::default()
        };
        let patch = parse_containers(&[container], &cfg);
        assert_eq!(
            patch.services["svc"].slots["default"].upstreams[0].address,
            "10.0.2.30:9000"
        );
    }

    #[test]
    fn compose_service_fallback_ipv6_and_exited_container_filtering() {
        let compose_ctr = make_container(
            "cmp1",
            "proj_web_1",
            vec![
                ("vaelway.enable", "true"),
                ("com.docker.compose.service", "web"),
                ("vaelway.port", "8080"),
                ("vaelway.protocol", "grpc"),
            ],
            vec![],
            vec![],
        );
        // Set IPv6 address on compose container
        let mut compose_ctr = compose_ctr;
        let mut nets = HashMap::new();
        nets.insert(
            "bridge".to_owned(),
            EndpointSettings {
                global_ipv6_address: Some("fd00::10".to_owned()),
                ..Default::default()
            },
        );
        compose_ctr.network_settings = Some(ContainerSummaryNetworkSettings {
            networks: Some(nets),
        });

        let mut exited_ctr = make_container(
            "ex1",
            "exited-web",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "web"),
                ("vaelway.port", "8080"),
            ],
            vec![("bridge", "172.17.0.99")],
            vec![],
        );
        exited_ctr.state = Some(ContainerSummaryStateEnum::EXITED);

        let patch = parse_containers(&[compose_ctr, exited_ctr], &DockerProviderConfig::default());
        assert_eq!(patch.services.len(), 1);
        let svc = &patch.services["web"];
        assert_eq!(svc.protocol, UpstreamProtocol::Grpc);
        assert_eq!(svc.slots["default"].upstreams.len(), 1);
        assert_eq!(svc.slots["default"].upstreams[0].address, "[fd00::10]:8080");
    }

    #[test]
    fn generated_patch_passes_vaelway_config_validation() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use vaelway_core::config::{ListenerConfig, ListenerProtocol, VaelwayConfig};

        let api = make_container(
            "v1",
            "api",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.slot", "blue"),
                ("vaelway.weight", "100"),
                ("vaelway.host", "api.example.com"),
                ("vaelway.path", "/api/{*rest}"),
                ("vaelway.healthcheck.path", "/healthz"),
                ("vaelway.ratelimit.per_second", "25"),
                ("vaelway.max_body", "2mb"),
            ],
            vec![("bridge", "172.17.0.50")],
            vec![tcp_port(8080, None)],
        );
        let sni = make_container(
            "v2",
            "sni-backend",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "sni_svc"),
                ("vaelway.tcp.mode", "sni_passthrough"),
                ("vaelway.tcp.listener", "tcp_443"),
                ("vaelway.tcp.sni", "vault.example.com"),
                ("vaelway.tcp.port", "8443"),
            ],
            vec![("bridge", "172.17.0.51")],
            vec![],
        );

        let patch = parse_containers(&[api, sni], &DockerProviderConfig::default());

        let mut cfg = VaelwayConfig::default();
        cfg.listeners.insert(
            "http".to_owned(),
            ListenerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            },
        );
        cfg.listeners.insert(
            "tcp_443".to_owned(),
            ListenerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
                protocol: ListenerProtocol::Tcp,
                ..ListenerConfig::default()
            },
        );
        cfg.services = patch.services;
        cfg.routes = patch.routes;
        cfg.tcp_services = patch.tcp_services;

        cfg.validate()
            .expect("docker-synthesized config must pass VaelwayConfig::validate()");
    }

    #[test]
    fn route_and_tcp_ip_filter_list_labels() {
        let ctr = make_container(
            "ipf1",
            "ipfilter-svc",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.host", "api.example.com"),
                ("vaelway.ip_filter.allow_lists", "partners, office"),
                ("vaelway.ip_filter.deny_lists", "bans"),
                ("vaelway.http.admin.path", "/admin"),
                ("vaelway.http.admin.ip_filter.allow_lists", "corp_vpn"),
                ("vaelway.tcp.listener", "tcp_5432"),
                ("vaelway.tcp.mode", "postgres"),
                ("vaelway.tcp.port", "5432"),
                ("vaelway.tcp.ip_filter.allow_lists", "db_clients"),
                ("vaelway.tcp.ip_filter.deny_lists", "bans"),
            ],
            vec![("bridge", "172.17.0.60")],
            vec![tcp_port(8080, None)],
        );

        let patch = parse_containers(&[ctr], &DockerProviderConfig::default());
        let admin_route = &patch.routes["api.admin"];
        let filter = admin_route.ip_filter.as_ref().expect("route ip_filter");
        assert_eq!(filter.allow_lists, vec!["corp_vpn"]);
        assert_eq!(filter.deny_lists, vec!["bans"]);

        let tcp = &patch.tcp_services["api"];
        let tcp_filter = tcp.ip_filter.as_ref().expect("tcp ip_filter");
        assert_eq!(tcp_filter.allow_lists, vec!["db_clients"]);
        assert_eq!(tcp_filter.deny_lists, vec!["bans"]);

        // Single-route container uses default route directly
        let single = make_container(
            "ipf2",
            "single-svc",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "single"),
                ("vaelway.host", "single.example.com"),
                ("vaelway.ip_filter.deny_lists", "tor_exit, bans"),
            ],
            vec![("bridge", "172.17.0.61")],
            vec![tcp_port(8080, None)],
        );
        let single_patch = parse_containers(&[single], &DockerProviderConfig::default());
        let single_filter = single_patch.routes["single"]
            .ip_filter
            .as_ref()
            .expect("single route ip_filter");
        assert_eq!(single_filter.deny_lists, vec!["tor_exit", "bans"]);
    }

    #[test]
    fn proxy_protocol_out_labels_parsed_and_unknown_rejected() {
        let ctr = make_container(
            "pp1",
            "pp-svc",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.host", "api.example.com"),
                ("vaelway.service.proxy_protocol_out", "v2"),
                ("vaelway.tcp.listener", "tcp_5432"),
                ("vaelway.tcp.mode", "tcp"),
                ("vaelway.tcp.port", "5432"),
                ("vaelway.tcp.proxy_protocol_out", "v1"),
            ],
            vec![("bridge", "172.17.0.70")],
            vec![tcp_port(8080, None)],
        );
        let invalid_http = make_container(
            "pp2",
            "pp-bad-http",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "bad_http"),
                ("vaelway.service.proxy_protocol_out", "v3"),
            ],
            vec![("bridge", "172.17.0.71")],
            vec![tcp_port(8080, None)],
        );
        let invalid_tcp = make_container(
            "pp3",
            "pp-bad-tcp",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "bad_tcp"),
                ("vaelway.tcp.listener", "tcp_5432"),
                ("vaelway.tcp.port", "5432"),
                ("vaelway.tcp.proxy_protocol_out", "invalid"),
            ],
            vec![("bridge", "172.17.0.72")],
            vec![],
        );

        let patch = parse_containers(
            &[ctr, invalid_http, invalid_tcp],
            &DockerProviderConfig::default(),
        );
        assert_eq!(
            patch.services["api"].proxy_protocol_out,
            Some(ProxyProtocolVersion::V2)
        );
        assert_eq!(
            patch.tcp_services["api"].proxy_protocol_out,
            Some(ProxyProtocolVersion::V1)
        );
        assert!(!patch.services.contains_key("bad_http"));
        assert!(!patch.tcp_services.contains_key("bad_tcp"));
    }

    #[test]
    fn nested_brace_route_path_rejected_and_good_container_kept() {
        assert!(is_valid_route_path("/api/{id}"));
        assert!(!is_valid_route_path("/api/{a{b}}"));
        let bad = make_container(
            "nested1",
            "nested-bad",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "badsvc"),
                ("vaelway.host", "bad.example.com"),
                ("vaelway.path", "/api/{a{b}}"),
            ],
            vec![("bridge", "172.17.0.80")],
            vec![tcp_port(8080, None)],
        );
        let good = make_container(
            "nested2",
            "nested-good",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "goodsvc"),
                ("vaelway.host", "good.example.com"),
                ("vaelway.path", "/api/{id}"),
            ],
            vec![("bridge", "172.17.0.81")],
            vec![tcp_port(8080, None)],
        );
        let patch = parse_containers(&[bad, good], &DockerProviderConfig::default());
        assert!(!patch.services.contains_key("badsvc"), "{patch:?}");
        assert!(patch.services.contains_key("goodsvc"), "{patch:?}");
    }

    #[test]
    fn bare_proxy_protocol_out_label_accepted_for_l7() {
        let ctr = make_container(
            "ppbare",
            "pp-bare",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.host", "api.example.com"),
                ("vaelway.proxy_protocol_out", "v2"),
            ],
            vec![("bridge", "172.17.0.82")],
            vec![tcp_port(8080, None)],
        );
        let patch = parse_containers(&[ctr], &DockerProviderConfig::default());
        assert_eq!(
            patch.services["api"].proxy_protocol_out,
            Some(ProxyProtocolVersion::V2)
        );
    }

    #[test]
    fn route_cors_labels_build_and_validate() {
        let valid = make_container(
            "cors1",
            "cors-ok",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.hosts", "api.example.com"),
                ("vaelway.cors.enabled", "true"),
                (
                    "vaelway.cors.allow_origins",
                    "https://app.example.com, https://*.example.com",
                ),
                ("vaelway.cors.allow_methods", "get, post, options"),
                ("vaelway.cors.allow_headers", "Authorization, Content-Type"),
                ("vaelway.cors.expose_headers", "X-Request-Id"),
                ("vaelway.cors.allow_credentials", "true"),
                ("vaelway.cors.max_age", "1h"),
                ("vaelway.cors.allow_private_network", "true"),
            ],
            vec![("bridge", "172.17.0.80")],
            vec![tcp_port(8080, None)],
        );

        let invalid_creds_wildcard = make_container(
            "cors2",
            "cors-bad",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "bad_cors"),
                ("vaelway.hosts", "bad.example.com"),
                ("vaelway.cors.allow_origins", "*"),
                ("vaelway.cors.allow_credentials", "true"),
            ],
            vec![("bridge", "172.17.0.81")],
            vec![tcp_port(8080, None)],
        );

        let patch = parse_containers(
            &[valid, invalid_creds_wildcard],
            &DockerProviderConfig::default(),
        );
        let cors = patch.routes["api"]
            .cors
            .as_ref()
            .expect("cors config present");
        assert!(cors.enabled);
        assert_eq!(
            cors.allow_origins,
            vec!["https://app.example.com", "https://*.example.com"]
        );
        assert_eq!(cors.allow_methods, vec!["GET", "POST", "OPTIONS"]);
        assert_eq!(cors.allow_headers, vec!["Authorization", "Content-Type"]);
        assert_eq!(cors.expose_headers, vec!["X-Request-Id"]);
        assert!(cors.allow_credentials);
        assert_eq!(cors.max_age, Some(ConfigDuration::from_secs(3600)));
        assert!(cors.allow_private_network);
        assert!(!patch.services.contains_key("bad_cors"));
    }

    #[test]
    fn route_compression_labels_build_and_validate() {
        let valid = make_container(
            "cmp1",
            "cmp-ok",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.hosts", "api.example.com"),
                ("vaelway.compression.enabled", "true"),
                ("vaelway.compression.algorithms", "gzip, br, zstd"),
                ("vaelway.compression.min_bytes", "512"),
                ("vaelway.compression.gzip_level", "6"),
                ("vaelway.compression.brotli_quality", "5"),
                ("vaelway.compression.zstd_level", "better"),
                (
                    "vaelway.compression.exclude_content_types",
                    "application/json, text/csv",
                ),
                ("vaelway.http.alt.compression.enabled", "false"),
            ],
            vec![("bridge", "172.17.0.90")],
            vec![tcp_port(8080, None)],
        );
        let invalid = make_container(
            "cmp2",
            "cmp-bad",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "bad"),
                ("vaelway.hosts", "bad.example.com"),
                ("vaelway.compression.gzip_level", "99"),
            ],
            vec![("bridge", "172.17.0.91")],
            vec![tcp_port(8080, None)],
        );

        let patch = parse_containers(&[valid, invalid], &DockerProviderConfig::default());
        // Top-level labels act as defaults for the multi-route `alt`, whose
        // own `compression.enabled=false` overrides the inherited `true`.
        let compression = patch.routes["api.alt"]
            .compression
            .as_ref()
            .expect("compression config present");
        assert!(!compression.enabled);
        assert_eq!(
            compression.algorithms,
            vec![
                CompressionAlgorithm::Gzip,
                CompressionAlgorithm::Br,
                CompressionAlgorithm::Zstd
            ]
        );
        assert_eq!(
            compression.min_bytes,
            vaelway_core::types::ConfigByteSize::from_bytes(512)
        );
        assert_eq!(compression.gzip_level, 6);
        assert_eq!(compression.brotli_quality, 5);
        assert_eq!(compression.zstd_level, ZstdLevel::Better);
        assert_eq!(
            compression.exclude_content_types,
            vec!["application/json", "text/csv"]
        );
        assert!(!patch.services.contains_key("bad"));
    }

    #[test]
    fn multi_route_compression_without_algorithms_uses_defaults() {
        let container = make_container(
            "cmp-multi",
            "cmp-multi",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.http.a.hosts", "api.example.com"),
                ("vaelway.http.a.paths", "/"),
                ("vaelway.compression.enabled", "true"),
            ],
            vec![("bridge", "172.17.0.92")],
            vec![tcp_port(8080, None)],
        );

        let patch = parse_containers(&[container], &DockerProviderConfig::default());
        let compression = patch.routes["api.a"]
            .compression
            .as_ref()
            .expect("compression config present");
        assert!(compression.enabled);
        assert_eq!(
            compression.algorithms,
            vec![
                CompressionAlgorithm::Zstd,
                CompressionAlgorithm::Br,
                CompressionAlgorithm::Gzip
            ]
        );
        assert!(patch.services.contains_key("api"));
    }
}
