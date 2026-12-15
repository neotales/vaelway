//! Declarative configuration AST, defaults, path normalization, and semantic validation.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::VaelwayError;
pub use crate::error::ValidationIssue;
use crate::ip_matcher::{CompiledIpList, is_catch_all_net};
use crate::types::{ConfigByteSize, ConfigDuration, REDACTED_SENTINEL, SecretString};

#[path = "dns_config.rs"]
mod dns_config;
#[path = "secret_env.rs"]
mod secret_env;
pub use dns_config::{AcmeDnsConfig, DnsProviderConfig};

#[cfg(test)]
#[path = "admin_auth_tests.rs"]
mod admin_auth_tests;

/// Top-level declarative configuration for Vaelway.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaelwayConfig {
    /// Configuration schema version (must be `1`).
    pub version: u32,
    /// Directory for persistent runtime state (certificates, ACME account, deployment ledger, logs).
    pub state_dir: PathBuf,
    /// Named network listeners (`http`, `https`, `tcp`).
    pub listeners: BTreeMap<String, ListenerConfig>,
    /// Named L7 HTTP/HTTPS routing rules.
    pub routes: BTreeMap<String, HttpRouteConfig>,
    /// Named L7 upstream services (and optional Blue/Green slots).
    pub services: BTreeMap<String, ServiceConfig>,
    /// Named L4 TCP / protocol-aware TLS services.
    pub tcp_services: BTreeMap<String, TcpServiceConfig>,
    /// Named IP/CIDR allow/deny lists (`inline`, `file`, `http`, `api`).
    pub ip_lists: BTreeMap<String, IpListConfig>,
    /// TLS termination, store, and Dev CA settings.
    pub tls: TlsConfig,
    /// Automatic certificate issuance and renewal via ACME (RFC 8555).
    pub acme: AcmeConfig,
    /// Control-plane Admin REST API settings.
    pub admin: AdminConfig,
    /// Embedded Web Dashboard UI settings.
    pub dashboard: DashboardConfig,
    /// Docker Engine label discovery provider settings.
    pub docker: DockerProviderConfig,
    /// Logging, Prometheus metrics, and OpenTelemetry export settings.
    pub observability: ObservabilityConfig,
    /// Global security settings (`trusted_proxies`, default body size caps).
    pub security: GlobalSecurityConfig,
}

impl Default for VaelwayConfig {
    fn default() -> Self {
        Self {
            version: 1,
            state_dir: PathBuf::from("./vaelway-state"),
            listeners: BTreeMap::new(),
            routes: BTreeMap::new(),
            services: BTreeMap::new(),
            tcp_services: BTreeMap::new(),
            ip_lists: BTreeMap::new(),
            tls: TlsConfig::default(),
            acme: AcmeConfig::default(),
            admin: AdminConfig::default(),
            dashboard: DashboardConfig::default(),
            docker: DockerProviderConfig::default(),
            observability: ObservabilityConfig::default(),
            security: GlobalSecurityConfig::default(),
        }
    }
}

impl VaelwayConfig {
    /// Resolves braced environment references in secrets only, using a caller-supplied snapshot.
    ///
    /// Missing references fail for enabled features; explicit `:?` requirements always fail.
    /// Unbraced dollar signs are literal. Substituted values are never expanded again.
    #[expect(
        clippy::too_many_lines,
        reason = "secret fields enumerated for lifecycle coverage"
    )]
    pub fn resolve_secret_env_vars(
        &mut self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(), Vec<ValidationIssue>> {
        let mut issues = Vec::new();
        for (name, route) in &mut self.routes {
            if let Some(oidc) = &mut route.oidc {
                let required = oidc.enabled;
                if let Some(secret) = &mut oidc.client_secret {
                    secret_env::resolve(
                        secret,
                        &format!("routes.{name}.oidc.client_secret"),
                        required,
                        &lookup,
                        &mut issues,
                    );
                }
                secret_env::resolve(
                    &mut oidc.cookie_secret,
                    &format!("routes.{name}.oidc.cookie_secret"),
                    required,
                    &lookup,
                    &mut issues,
                );
            }
        }
        if let Some(oidc) = &mut self.admin.oidc {
            let required = self.admin.enabled && oidc.enabled;
            if let Some(secret) = &mut oidc.client_secret {
                secret_env::resolve(
                    secret,
                    "admin.oidc.client_secret",
                    required,
                    &lookup,
                    &mut issues,
                );
            }
            secret_env::resolve(
                &mut oidc.cookie_secret,
                "admin.oidc.cookie_secret",
                required,
                &lookup,
                &mut issues,
            );
        }
        for (i, user) in self.admin.users.iter_mut().enumerate() {
            secret_env::resolve(
                &mut user.password_hash,
                &format!("admin.users[{i}].password_hash"),
                self.admin.enabled,
                &lookup,
                &mut issues,
            );
        }
        if let Some(secret) = &mut self.admin.session_secret {
            secret_env::resolve(
                secret,
                "admin.session_secret",
                self.admin.enabled,
                &lookup,
                &mut issues,
            );
        }
        if let Some(proxy) = &mut self.admin.trusted_proxy
            && let Some(secret) = &mut proxy.shared_secret
        {
            secret_env::resolve(
                secret,
                "admin.trusted_proxy.shared_secret",
                self.admin.enabled && proxy.enabled,
                &lookup,
                &mut issues,
            );
        }
        for (i, secret) in self.admin.bearer_tokens.iter_mut().enumerate() {
            secret_env::resolve(
                secret,
                &format!("admin.bearer_tokens[{i}]"),
                self.admin.enabled,
                &lookup,
                &mut issues,
            );
        }
        if let Some(secret) = &mut self.acme.eab_hmac_key {
            secret_env::resolve(
                secret,
                "acme.eab_hmac_key",
                self.acme.enabled && self.acme.eab_kid.is_some(),
                &lookup,
                &mut issues,
            );
        }
        if let Some(dns) = &mut self.acme.dns {
            let required = self.acme.enabled && self.acme.challenge == AcmeChallengeType::Dns01;
            for (name, secret) in dns.provider.secrets_mut() {
                secret_env::resolve(
                    secret,
                    &format!("acme.dns.{name}"),
                    required,
                    &lookup,
                    &mut issues,
                );
            }
        }
        for (list_name, list_cfg) in &mut self.ip_lists {
            if let IpListConfig::Http { headers, .. } = list_cfg {
                for (header_name, secret) in headers {
                    secret_env::resolve(
                        secret,
                        &format!("ip_lists.{list_name}.headers.{header_name}"),
                        true,
                        &lookup,
                        &mut issues,
                    );
                }
            }
        }
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }

    /// Resolves secret references using the current process environment.
    pub fn resolve_secret_env_vars_from_env(&mut self) -> Result<(), Vec<ValidationIssue>> {
        self.resolve_secret_env_vars(|name| std::env::var(name).ok())
    }

    /// Resolves redaction markers against live credentials, never against public snapshots.
    #[expect(
        clippy::too_many_lines,
        reason = "secret fields enumerated for lifecycle coverage"
    )]
    pub fn preserve_redacted_secrets_from(&mut self, live: &VaelwayConfig) {
        fn restore_oidc(current: &mut OidcConfig, original: &OidcConfig) {
            if current.cookie_secret.expose() == REDACTED_SENTINEL {
                current.cookie_secret.clone_from(&original.cookie_secret);
            }
            if current
                .client_secret
                .as_ref()
                .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
            {
                current.client_secret.clone_from(&original.client_secret);
            }
        }
        for (name, route) in &mut self.routes {
            if let (Some(oidc), Some(original)) = (
                &mut route.oidc,
                live.routes.get(name).and_then(|r| r.oidc.as_ref()),
            ) {
                restore_oidc(oidc, original);
            }
        }
        if let (Some(oidc), Some(original)) = (&mut self.admin.oidc, live.admin.oidc.as_ref()) {
            restore_oidc(oidc, original);
        }
        for user in &mut self.admin.users {
            if user.password_hash.expose() == REDACTED_SENTINEL
                && let Some(original) = live
                    .admin
                    .users
                    .iter()
                    .find(|old| old.username.eq_ignore_ascii_case(&user.username))
            {
                user.password_hash.clone_from(&original.password_hash);
            }
        }
        if self
            .admin
            .session_secret
            .as_ref()
            .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
        {
            self.admin
                .session_secret
                .clone_from(&live.admin.session_secret);
        }
        if let (Some(proxy), Some(original)) =
            (&mut self.admin.trusted_proxy, &live.admin.trusted_proxy)
            && proxy
                .shared_secret
                .as_ref()
                .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
        {
            proxy.shared_secret.clone_from(&original.shared_secret);
        }
        if let (Some(dns), Some(original)) = (&mut self.acme.dns, &live.acme.dns) {
            dns.provider.preserve_secrets(&original.provider);
        }
        if !self.admin.bearer_tokens.is_empty()
            && self
                .admin
                .bearer_tokens
                .iter()
                .all(|s| s.expose() == REDACTED_SENTINEL)
        {
            self.admin
                .bearer_tokens
                .clone_from(&live.admin.bearer_tokens);
        } else {
            for (idx, secret) in self.admin.bearer_tokens.iter_mut().enumerate() {
                if secret.expose() == REDACTED_SENTINEL
                    && let Some(original) = live.admin.bearer_tokens.get(idx)
                {
                    secret.clone_from(original);
                }
            }
        }
        if self
            .acme
            .eab_hmac_key
            .as_ref()
            .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
        {
            self.acme.eab_hmac_key.clone_from(&live.acme.eab_hmac_key);
        }
        for (list_name, list_cfg) in &mut self.ip_lists {
            if let (
                IpListConfig::Http { headers, .. },
                Some(IpListConfig::Http {
                    headers: live_headers,
                    ..
                }),
            ) = (list_cfg, live.ip_lists.get(list_name))
            {
                for (header_name, secret) in headers {
                    if secret.expose() == REDACTED_SENTINEL
                        && let Some(original) = live_headers.get(header_name)
                    {
                        secret.clone_from(original);
                    }
                }
            }
        }
    }

    /// Serializes the configuration to a JSON value with all [`SecretString`] fields masked.
    pub fn redacted_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }

    /// Validates the full configuration, returning all discovered [`ValidationIssue`]s.
    pub fn validate(&self) -> Result<(), Vec<ValidationIssue>> {
        let mut issues = Vec::new();
        for (idx, secret) in self.admin.bearer_tokens.iter().enumerate() {
            if secret.expose() == REDACTED_SENTINEL {
                issues.push(ValidationIssue::new(
                    format!("admin.bearer_tokens[{idx}]"),
                    "redaction marker is not a credential; preserve the live secret or supply a new token",
                ));
            }
        }
        if self
            .acme
            .eab_hmac_key
            .as_ref()
            .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
        {
            issues.push(ValidationIssue::new(
                "acme.eab_hmac_key",
                "redaction marker is not a credential; preserve the live secret or supply a new key",
            ));
        }
        for (list_name, list_cfg) in &self.ip_lists {
            if let IpListConfig::Http { headers, .. } = list_cfg {
                for (header_name, secret) in headers {
                    if secret.expose() == REDACTED_SENTINEL {
                        issues.push(ValidationIssue::new(
                            format!("ip_lists.{list_name}.headers.{header_name}"),
                            "redaction marker is not a credential; preserve the live secret or supply a new header value",
                        ));
                    }
                }
            }
        }

        if self.version != 1 {
            issues.push(ValidationIssue::new(
                "version",
                format!("unsupported config version {} (expected 1)", self.version),
            ));
        }

        validate_listeners(&self.listeners, &self.security, &self.ip_lists, &mut issues);
        validate_services(&self.services, &mut issues);
        validate_routes(&self.routes, &self.services, &mut issues);
        validate_tcp_services(&self.tcp_services, &self.listeners, &mut issues);
        validate_admin_and_dashboard(&self.admin, &self.dashboard, &mut issues);
        validate_tls_and_acme(&self.tls, &self.acme, &mut issues);
        if let Some(dns) = &self.acme.dns {
            issues
                .extend(dns.provider.validate(
                    self.acme.enabled && self.acme.challenge == AcmeChallengeType::Dns01,
                ));
        } else if self.acme.enabled && self.acme.challenge == AcmeChallengeType::Dns01 {
            issues.push(ValidationIssue::new(
                "acme.dns",
                "DNS-01 requires a DNS provider",
            ));
        }
        if let Some(compression) = &self.security.compression {
            validate_compression_policy("security.compression", compression, &mut issues);
        }
        validate_ip_lists(&self.ip_lists, &mut issues);
        validate_ip_list_references(self, &mut issues);
        validate_observability(&self.observability, &mut issues);

        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }
}

/// Network listener configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenerConfig {
    /// Socket address to bind (e.g., `0.0.0.0:80`, `0.0.0.0:443`).
    pub bind: SocketAddr,
    /// Listener protocol (`http`, `https`, or `tcp`).
    pub protocol: ListenerProtocol,
    /// Whether TLS termination is enabled on this listener.
    pub tls: bool,
    /// Whether HTTP/2 ALPN negotiation is enabled.
    pub http2: bool,
    /// Whether cleartext HTTP/2 prior-knowledge (`h2c`) is accepted on `http` listeners.
    pub h2c: bool,
    /// If set on an `http` listener, responds with `308 Permanent Redirect` to HTTPS (after ACME HTTP-01).
    pub redirect_https_port: Option<u16>,
    /// Socket read timeout.
    pub read_timeout: ConfigDuration,
    /// Socket write timeout.
    pub write_timeout: ConfigDuration,
    /// Idle keep-alive connection timeout.
    pub idle_timeout: ConfigDuration,
    /// Maximum graceful drain duration during reload/shutdown.
    pub drain_timeout: ConfigDuration,
    /// Optional concurrent connection cap for this listener.
    pub max_connections: Option<usize>,
    /// Inbound `HAProxy` PROXY protocol v1/v2 configuration (startup-only).
    pub proxy_protocol: ProxyProtocolInboundConfig,
    /// Optional HTTP/3 over QUIC configuration (startup-only; HTTPS/TLS listeners only).
    #[serde(default)]
    pub http3: Option<Http3Config>,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
            protocol: ListenerProtocol::Http,
            tls: false,
            http2: true,
            h2c: false,
            redirect_https_port: None,
            read_timeout: ConfigDuration::from_secs(30),
            write_timeout: ConfigDuration::from_secs(30),
            idle_timeout: ConfigDuration::from_secs(60),
            drain_timeout: ConfigDuration::from_secs(15),
            max_connections: Some(4096),
            proxy_protocol: ProxyProtocolInboundConfig::default(),
            http3: None,
        }
    }
}

/// Default `alt_svc_max_age` for HTTP/3 `Alt-Svc` advertisements (86400s).
#[must_use]
pub const fn default_alt_svc_max_age() -> u32 {
    86_400
}

/// Default maximum concurrent bidirectional QUIC streams per HTTP/3 connection (100).
#[must_use]
pub const fn default_h3_max_bidi_streams() -> u32 {
    100
}

/// Default HTTP/3 QUIC idle timeout (30s).
#[must_use]
pub fn default_h3_max_idle_timeout() -> ConfigDuration {
    ConfigDuration::from_secs(30)
}

/// Default maximum HTTP/3 header list size (64 KiB).
#[must_use]
pub const fn default_h3_max_header_list_size() -> ConfigByteSize {
    ConfigByteSize::from_bytes(65_536)
}

/// Default maximum incoming QUIC connections per HTTP/3 listener (4096).
#[must_use]
pub const fn default_h3_max_incoming() -> usize {
    4096
}

/// HTTP/3 over QUIC settings for an HTTPS listener (startup-only).
///
/// When an `http3` block is present, `enabled` defaults to `true`; the
/// listener-level default remains `None` (HTTP/3 off).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools, reason = "declarative config flags")]
pub struct Http3Config {
    /// Enable HTTP/3 (QUIC/UDP) on this listener (default `true` when block present).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// UDP bind address (defaults to the listener's bound TCP address).
    pub udp_bind: Option<SocketAddr>,
    /// Advertise `Alt-Svc: h3=...` on HTTPS TCP responses (default `true`).
    #[serde(default = "default_true")]
    pub advertise_alt_svc: bool,
    /// `Alt-Svc` `ma` (max-age) value in seconds (not a duration string; default 86400 seconds).
    #[serde(default = "default_alt_svc_max_age")]
    pub alt_svc_max_age: u32,
    /// Maximum concurrent bidirectional streams per QUIC connection (default 100).
    #[serde(default = "default_h3_max_bidi_streams")]
    pub max_concurrent_bidi_streams: u32,
    /// QUIC idle timeout before connection close (default 30s).
    #[serde(default = "default_h3_max_idle_timeout")]
    pub max_idle_timeout: ConfigDuration,
    /// Accept QUIC 0-RTT early data (default `false`; replayable).
    pub enable_0rtt: bool,
    /// Force address validation (`Retry`) before accepting handshakes (default `false`).
    pub require_retry_token: bool,
    /// Maximum concurrent incoming QUIC connections (default 4096).
    #[serde(default = "default_h3_max_incoming")]
    pub max_incoming: usize,
    /// Maximum HTTP/3 header list size in bytes (default 64 KiB, `1024..=1048576`).
    #[serde(default = "default_h3_max_header_list_size")]
    pub max_header_list_size: ConfigByteSize,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: true,
            udp_bind: None,
            advertise_alt_svc: true,
            alt_svc_max_age: default_alt_svc_max_age(),
            max_concurrent_bidi_streams: default_h3_max_bidi_streams(),
            max_idle_timeout: default_h3_max_idle_timeout(),
            enable_0rtt: false,
            require_retry_token: false,
            max_incoming: default_h3_max_incoming(),
            max_header_list_size: default_h3_max_header_list_size(),
        }
    }
}

/// Supported `HAProxy` PROXY protocol versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocolVersion {
    /// PROXY protocol v1 (human-readable text header).
    V1,
    /// PROXY protocol v2 (binary header).
    V2,
}

/// Inbound `HAProxy` PROXY protocol settings for a listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyProtocolInboundConfig {
    /// Expect a PROXY protocol v1/v2 header on accepted TCP connections.
    pub enabled: bool,
    /// Direct socket-peer CIDRs trusted to supply PROXY headers (catch-all `/0` rejected).
    ///
    /// When both `trusted_cidrs` and `trusted_lists` are empty, inherits
    /// `security.trusted_proxies` and `security.trusted_proxies_lists`.
    pub trusted_cidrs: Vec<IpNet>,
    /// Named `ip_lists` references trusted to supply PROXY headers.
    pub trusted_lists: Vec<String>,
    /// Allowed PROXY protocol versions (defaults to `[V1, V2]`).
    pub allow_versions: Vec<ProxyProtocolVersion>,
    /// Maximum duration allowed to read the PROXY header before closing the connection.
    pub read_timeout: ConfigDuration,
    /// Maximum allowed PROXY header size as a [`ConfigByteSize`] (`16..=65536` bytes, defaults to `4096`); accepts a bare integer or a string such as `"4kib"`.
    pub max_header_bytes: ConfigByteSize,
}

impl Default for ProxyProtocolInboundConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted_cidrs: Vec::new(),
            trusted_lists: Vec::new(),
            allow_versions: vec![ProxyProtocolVersion::V1, ProxyProtocolVersion::V2],
            read_timeout: ConfigDuration::from_secs(2),
            max_header_bytes: ConfigByteSize::from_bytes(4096),
        }
    }
}

/// Supported listener protocols.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerProtocol {
    /// Cleartext HTTP/1.1 (and optional `h2c`).
    #[default]
    Http,
    /// TLS-terminated HTTP/1.1 + HTTP/2.
    Https,
    /// Raw L4 TCP / protocol-aware TLS listener.
    Tcp,
}

/// L7 HTTP route rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpRouteConfig {
    /// Route matching priority (higher wins on tie).
    pub priority: i32,
    /// Host matchers (`"api.example.com"`, `"*.example.com"`, or `"*"`). Empty matches any host.
    pub hosts: Vec<String>,
    /// `matchit` path patterns (e.g., `"/api/{*rest}"`, `"/health"`). Empty matches all paths.
    pub paths: Vec<String>,
    /// Allowed HTTP methods (empty matches all methods).
    pub methods: Vec<String>,
    /// Required request header predicates.
    pub headers: BTreeMap<String, HeaderMatch>,
    /// Target [`ServiceConfig`] key.
    pub service: String,
    /// Edge-local synthetic response.
    pub respond: Option<StaticResponseConfig>,
    /// Edge-local redirect.
    pub redirect: Option<StaticRedirectConfig>,
    /// Edge-local static file server.
    pub file_server: Option<FileServerConfig>,
    /// HTTP authentication subrequest policy.
    pub forward_auth: Option<ForwardAuthConfig>,
    /// Optional URL path rewrite rule.
    pub rewrite: Option<PathRewriteConfig>,
    /// Optional per-route request/idle timeout overrides.
    pub timeouts: Option<RouteTimeoutsConfig>,
    /// Optional idempotent retry policy.
    pub retry: Option<RetryConfig>,
    /// Optional GCRA rate limiting rule.
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional stateless JWT/JWKS forward-auth verification (RS256/ES256/ES384/EdDSA).
    pub jwt_auth: Option<JwtAuthConfig>,
    /// Optional OIDC Authorization Code + PKCE (`S256`) browser authentication (hot-reloadable).
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    /// Optional client CIDR allow/deny filter.
    pub ip_filter: Option<IpFilterConfig>,
    /// Optional maximum request body size override.
    pub max_body_bytes: Option<ConfigByteSize>,
    /// Optional security response headers.
    pub security_headers: Option<SecurityHeadersConfig>,
    /// Optional route-level CORS policy.
    pub cors: Option<CorsConfig>,
    /// Optional per-route dynamic response compression policy (hot-reloadable).
    ///
    /// `None` inherits [`GlobalSecurityConfig::compression`]; when both are
    /// `None`, dynamic compression is off.
    pub compression: Option<CompressionConfig>,
    /// Optional bounded async traffic mirroring to a shadow service or slot.
    ///
    /// Hot-reloadable; `None` (the default) disables mirroring. Only valid on
    /// `service` routes.
    pub mirror: Option<TrafficMirrorConfig>,
    /// Upstream request header mutations.
    pub request_headers: HeaderMutationConfig,
    /// Client response header mutations.
    pub response_headers: HeaderMutationConfig,
    /// Whether HTTP `Upgrade` / WebSocket tunneling is allowed (default `true`).
    pub websocket: bool,
}

impl Default for HttpRouteConfig {
    fn default() -> Self {
        Self {
            priority: 0,
            hosts: Vec::new(),
            paths: Vec::new(),
            methods: Vec::new(),
            headers: BTreeMap::new(),
            service: String::new(),
            respond: None,
            redirect: None,
            file_server: None,
            forward_auth: None,
            rewrite: None,
            timeouts: None,
            retry: None,
            rate_limit: None,
            jwt_auth: None,
            oidc: None,
            ip_filter: None,
            max_body_bytes: None,
            security_headers: None,
            cors: None,
            compression: None,
            mirror: None,
            request_headers: HeaderMutationConfig::default(),
            response_headers: HeaderMutationConfig::default(),
            websocket: true,
        }
    }
}

impl HttpRouteConfig {
    /// Creates a minimal route targeting `service` with `websocket: true`.
    pub fn for_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            websocket: true,
            ..Self::default()
        }
    }
}

/// Edge-local HTTP response (body limited to 64 KiB).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticResponseConfig {
    /// HTTP status.
    pub status: u16,
    /// Optional MIME type.
    pub content_type: Option<String>,
    /// UTF-8 response body.
    pub body: String,
    /// Additional response headers.
    pub headers: BTreeMap<String, String>,
}

impl Default for StaticResponseConfig {
    fn default() -> Self {
        Self {
            status: 200,
            content_type: None,
            body: String::new(),
            headers: BTreeMap::new(),
        }
    }
}

/// Edge-local HTTP redirect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticRedirectConfig {
    /// Location header value.
    pub to: String,
    /// Redirect status.
    pub status: u16,
}

impl Default for StaticRedirectConfig {
    fn default() -> Self {
        Self {
            to: String::new(),
            status: 308,
        }
    }
}

/// Edge-local static file server configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent boolean file-server feature flags matching public config schema"
)]
pub struct FileServerConfig {
    /// Root directory to serve files from.
    pub root: PathBuf,
    /// Ordered index filenames checked when a request targets a directory.
    pub index: Vec<String>,
    /// Relative path inside `root` served with `200 OK` when no matching file exists.
    pub fallback: Option<String>,
    /// Serve precompressed `.zst`, `.br`, or `.gz` sidecars when accepted by the client.
    pub precompressed: bool,
    /// Directory listing toggle (unsupported in `0.1.0`; must remain `false`).
    pub browse: bool,
    /// Emit `ETag` headers and evaluate `If-None-Match` / `If-Range`.
    pub etag: bool,
    /// Optional `Cache-Control` header value applied to served file responses.
    pub cache_control: Option<String>,
    /// Allow serving files or directories with leading-dot segments.
    pub hidden_files: bool,
}

impl Default for FileServerConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::new(),
            index: vec!["index.html".to_owned()],
            fallback: None,
            precompressed: false,
            browse: false,
            etag: true,
            cache_control: None,
            hidden_files: false,
        }
    }
}

/// Failure policy for HTTP authentication subrequests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardAuthOnError {
    /// Fail closed.
    #[default]
    Deny,
    /// Continue without identity on transport failure.
    Allow,
}

/// HTTP authentication subrequest policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardAuthConfig {
    /// Absolute HTTP(S) endpoint.
    pub url: String,
    /// Subrequest deadline.
    pub timeout: ConfigDuration,
    /// Client headers supplied to the authentication server.
    pub pass_headers: Vec<String>,
    /// Verified identity headers copied to the backend.
    pub copy_headers: Vec<String>,
    /// Transport failure policy.
    pub on_error: ForwardAuthOnError,
}

impl Default for ForwardAuthConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            timeout: ConfigDuration::from_secs(5),
            pass_headers: vec!["Cookie".into(), "Authorization".into(), "X-API-Key".into()],
            copy_headers: Vec::new(),
            on_error: ForwardAuthOnError::Deny,
        }
    }
}

/// Request header matching predicate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeaderMatch {
    /// Shorthand exact header value match.
    Exact(String),
    /// Explicit rule supporting exact, prefix, or presence checks.
    Rule {
        /// Exact value required.
        exact: Option<String>,
        /// Required value prefix.
        prefix: Option<String>,
        /// Whether the header must be present (`true`) or absent (`false`).
        present: Option<bool>,
    },
}

/// Path rewriting transformation applied before forwarding upstream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathRewriteConfig {
    /// Leading path prefix to strip if matched.
    pub strip_prefix: Option<String>,
    /// Prefix to prepend after stripping.
    pub add_prefix: Option<String>,
    /// Replace the entire path with a fixed value.
    pub replace_path: Option<String>,
}

/// Per-route timeout overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteTimeoutsConfig {
    /// Total upstream request timeout.
    pub request: Option<ConfigDuration>,
    /// Connection idle timeout.
    pub idle: Option<ConfigDuration>,
}

/// Header mutation operations (`set`, `add`, `remove`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeaderMutationConfig {
    /// Headers to overwrite or insert.
    pub set: BTreeMap<String, String>,
    /// Headers to append without removing existing values.
    pub add: BTreeMap<String, String>,
    /// Header names to strip.
    pub remove: Vec<String>,
}

/// Upstream L7 service configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// Preserve the original HTTP authority unless overridden.
    pub preserve_host: bool,
    /// Explicit backend Host header.
    pub upstream_host: Option<String>,
    /// Upstream wire protocol.
    pub protocol: UpstreamProtocol,
    /// Load-balancing algorithm across healthy upstreams.
    pub lb: LbAlgorithm,
    /// Named Blue/Green deployment slots (`"blue"`, `"green"`, ...).
    pub slots: BTreeMap<String, SlotConfig>,
    /// Shorthand upstream list when using a single implicit `"default"` slot.
    pub upstreams: Vec<UpstreamConfig>,
    /// Optional header/cookie slot pinning rules.
    pub slot_pinning: Option<SlotPinningConfig>,
    /// Optional automatic canary rollback policy.
    pub auto_rollback: Option<AutoRollbackConfig>,
    /// Optional active HTTP health probe configuration.
    pub health_check: Option<HealthCheckConfig>,
    /// Optional passive ejection configuration.
    pub passive_health: Option<PassiveHealthConfig>,
    /// Optional per-upstream circuit breaker configuration.
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Optional bounded concurrency bulkhead configuration.
    pub bulkhead: Option<BulkheadConfig>,
    /// Upstream TLS client settings.
    pub tls_upstream: UpstreamTlsConfig,
    /// Optional outbound PROXY protocol header version sent on fresh upstream connections.
    pub proxy_protocol_out: Option<ProxyProtocolVersion>,
    /// TCP connect timeout to upstream.
    pub connect_timeout: ConfigDuration,
    /// Default request timeout for this service.
    pub request_timeout: ConfigDuration,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            preserve_host: true,
            upstream_host: None,
            protocol: UpstreamProtocol::Http1,
            lb: LbAlgorithm::RoundRobin,
            slots: BTreeMap::new(),
            upstreams: Vec::new(),
            slot_pinning: None,
            auto_rollback: None,
            health_check: None,
            passive_health: None,
            circuit_breaker: None,
            bulkhead: None,
            tls_upstream: UpstreamTlsConfig::default(),
            proxy_protocol_out: None,
            connect_timeout: ConfigDuration::from_secs(5),
            request_timeout: ConfigDuration::from_secs(30),
        }
    }
}

/// Upstream wire protocol for L7 services.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    /// HTTP/1.1 over TCP.
    #[default]
    Http1,
    /// Cleartext HTTP/2 (`h2c`).
    H2c,
    /// gRPC over HTTP/2 (`h2c` or `https` depending on `tls_upstream`).
    Grpc,
    /// HTTP/1.1 or HTTP/2 over TLS.
    Https,
}

/// Load-balancing strategy across upstreams in a slot or TCP service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LbAlgorithm {
    /// Cycle through healthy upstreams sequentially.
    #[default]
    RoundRobin,
    /// Weighted round-robin proportional to `UpstreamConfig::weight`.
    Weighted,
    /// Pick upstream with fewest active in-flight connections.
    LeastConn,
    /// Consistent hash of client IP address.
    IpHash,
}

/// A named Blue/Green deployment slot inside a [`ServiceConfig`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlotConfig {
    /// Traffic weight (`0..=100`).
    pub weight: u8,
    /// Target upstream endpoints assigned to this slot.
    pub upstreams: Vec<UpstreamConfig>,
}

/// Individual upstream backend endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamConfig {
    /// Host/IP and port (e.g., `"127.0.0.1:8081"` or `"app-blue:8080"`).
    pub address: String,
    /// Relative load-balancing weight (default `1`).
    pub weight: u32,
    /// Optional per-upstream active connection limit.
    pub max_conns: Option<usize>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            address: String::new(),
            weight: 1,
            max_conns: None,
        }
    }
}

/// Explicit slot pinning rules via request header or cookie.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlotPinningConfig {
    /// Request header name selecting a slot (e.g., `"X-Vaelway-Slot"`).
    pub header: Option<String>,
    /// Cookie name selecting a slot (e.g., `"vaelway_slot"`).
    pub cookie: Option<String>,
    /// Whether pinned traffic may route to a slot with zero healthy upstreams.
    pub allow_unhealthy: bool,
}

/// Automatic rollback threshold configuration during canary/promotion watch windows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoRollbackConfig {
    /// Whether automatic rollback watching is enabled.
    pub enabled: bool,
    /// Duration to monitor error rates after promotion or weight shift.
    pub watch_window: ConfigDuration,
    /// Evaluation tick interval.
    pub eval_interval: ConfigDuration,
    /// Fraction of `5xx`/upstream errors (`0.0 < threshold <= 1.0`) triggering rollback.
    pub error_rate_threshold: f64,
    /// Minimum request count before evaluating `error_rate_threshold`.
    pub min_requests: u64,
    /// Consecutive upstream/5xx failures triggering immediate rollback.
    pub consecutive_failures: u32,
}

impl Default for AutoRollbackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            watch_window: ConfigDuration::from_secs(60),
            eval_interval: ConfigDuration::from_secs(1),
            error_rate_threshold: 0.05,
            min_requests: 20,
            consecutive_failures: 10,
        }
    }
}

/// Active HTTP health check configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthCheckConfig {
    /// Explicit probe Host header.
    pub host: Option<String>,
    /// Probe HTTP method.
    pub method: String,
    /// Additional probe headers.
    pub headers: BTreeMap<String, String>,
    /// HTTP probe request path (e.g., `"/healthz"`).
    pub path: String,
    /// Probe interval.
    pub interval: ConfigDuration,
    /// Single probe timeout.
    pub timeout: ConfigDuration,
    /// Consecutive successes required to mark an unhealthy upstream healthy.
    pub healthy_threshold: u32,
    /// Consecutive failures required to mark a healthy upstream unhealthy.
    pub unhealthy_threshold: u32,
    /// Explicit acceptable HTTP status codes (empty accepts `200..=399`).
    pub expected_statuses: Vec<u16>,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            host: None,
            method: "GET".into(),
            headers: BTreeMap::new(),
            path: "/healthz".to_owned(),
            interval: ConfigDuration::from_secs(10),
            timeout: ConfigDuration::from_secs(2),
            healthy_threshold: 2,
            unhealthy_threshold: 3,
            expected_statuses: Vec::new(),
        }
    }
}

/// Passive health ejection configuration based on live request failures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassiveHealthConfig {
    /// Consecutive upstream errors before temporarily ejecting the endpoint.
    pub consecutive_failures: u32,
    /// Duration an ejected upstream remains out of rotation.
    pub eject_duration: ConfigDuration,
}

impl Default for PassiveHealthConfig {
    fn default() -> Self {
        Self {
            consecutive_failures: 5,
            eject_duration: ConfigDuration::from_secs(30),
        }
    }
}

/// Idempotent HTTP retry policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RetryConfig {
    /// Total attempts including the initial attempt.
    pub max_attempts: u32,
    /// Initial exponential backoff delay.
    pub base_delay: ConfigDuration,
    /// Maximum backoff delay cap.
    pub max_delay: ConfigDuration,
    /// Overall retry time budget across all attempts.
    pub budget: ConfigDuration,
    /// Whether retryable status codes (`408`, `429`, `5xx`) trigger retries.
    pub retry_on_status: bool,
    /// Maximum request body buffered in memory for idempotent body rewind (`PUT`/`DELETE`).
    pub max_buffered_body_bytes: ConfigByteSize,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: ConfigDuration::from_millis(50),
            max_delay: ConfigDuration::from_secs(1),
            budget: ConfigDuration::from_secs(5),
            retry_on_status: true,
            max_buffered_body_bytes: ConfigByteSize::from_bytes(1_000_000),
        }
    }
}

/// GCRA rate-limiting configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Requests permitted per second.
    pub per_second: Option<u32>,
    /// Requests permitted per minute.
    pub per_minute: Option<u32>,
    /// Requests permitted per hour.
    pub per_hour: Option<u32>,
    /// Requests permitted per day.
    pub per_day: Option<u32>,
    /// Partition key strategy.
    pub key_by: RateLimitKeyBy,
    /// Optional aggregate route-wide limit per second.
    pub route_limit: Option<u32>,
}

/// Key extraction mode for rate limiting.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKeyBy {
    /// Partition by client IP address.
    #[default]
    Ip,
    /// Partition by `(route_name, client_ip)`.
    RouteAndIp,
    /// Partition by value of a named request header.
    Header(String),
}

/// Per-upstream circuit breaker configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures to trip the circuit breaker open.
    pub failure_threshold: u32,
    /// Open-circuit cooldown before transitioning to half-open.
    pub break_duration: ConfigDuration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            break_duration: ConfigDuration::from_secs(30),
        }
    }
}

/// Bounded concurrency bulkhead configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BulkheadConfig {
    /// Maximum concurrent in-flight requests.
    pub max_in_flight: usize,
    /// Maximum waiting queue size before shedding load.
    pub max_queue: usize,
}

impl Default for BulkheadConfig {
    fn default() -> Self {
        Self {
            max_in_flight: 256,
            max_queue: 64,
        }
    }
}

/// Asymmetric JWT signing algorithm accepted by [`JwtAuthConfig`].
///
/// `none` and symmetric (`HS*`) algorithms are deliberately not representable:
/// a token can never verify against a shared secret or without a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    /// Ed25519 (`OKP`/`Ed25519` JWKs).
    #[serde(rename = "EdDSA", alias = "eddsa", alias = "EDDSA", alias = "EdDsa")]
    EdDsa,
    /// ECDSA over P-256 with SHA-256 (`EC`/`P-256` JWKs).
    #[serde(rename = "ES256", alias = "es256")]
    Es256,
    /// ECDSA over P-384 with SHA-384 (`EC`/`P-384` JWKs).
    #[serde(rename = "ES384", alias = "es384")]
    Es384,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`RSA` JWKs, modulus >= 2048 bits).
    #[serde(rename = "RS256", alias = "rs256")]
    Rs256,
}

impl JwtAlgorithm {
    /// Returns the canonical JWT `alg` header name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
        }
    }

    /// Parses a canonical JWT `alg` header name; anything else (including
    /// `none` and `HS*`) returns `None`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "EdDSA" => Some(Self::EdDsa),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "RS256" => Some(Self::Rs256),
            _ => None,
        }
    }
}

/// Default `allowed_algorithms` for [`JwtAuthConfig`]: every supported
/// asymmetric algorithm, so existing Ed25519-only configs keep working.
#[must_use]
pub fn default_jwt_algorithms() -> Vec<JwtAlgorithm> {
    vec![
        JwtAlgorithm::EdDsa,
        JwtAlgorithm::Es384,
        JwtAlgorithm::Es256,
        JwtAlgorithm::Rs256,
    ]
}

/// Default minimum interval between forced JWKS refreshes on an unknown `kid`.
#[must_use]
pub fn default_jwks_min_refresh() -> ConfigDuration {
    ConfigDuration::from_secs(10)
}

/// Stateless JWT/JWKS authentication configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JwtAuthConfig {
    /// Inline JWKS JSON document.
    pub jwks_json: Option<String>,
    /// Remote JWKS endpoint URL.
    pub jwks_url: Option<String>,
    /// Periodic JWKS refresh interval.
    pub jwks_refresh: ConfigDuration,
    /// Minimum interval between forced JWKS refreshes triggered by an unknown `kid`.
    #[serde(default = "default_jwks_min_refresh")]
    pub jwks_min_refresh_interval: ConfigDuration,
    /// Asymmetric algorithms this verifier accepts (never `none`/`HS*`).
    #[serde(default = "default_jwt_algorithms")]
    pub allowed_algorithms: Vec<JwtAlgorithm>,
    /// Permit cleartext `http://` JWKS URLs (default `false`: `https://` only).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Permit private/loopback JWKS destinations (default `false`).
    /// Link-local metadata ranges are always blocked by the fetch client.
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Expected `iss` claim.
    pub issuer: Option<String>,
    /// Expected `aud` claim.
    pub audience: Option<String>,
    /// Scopes required in the verified token.
    pub required_scopes: Vec<String>,
    /// Allowed clock skew during `exp`/`nbf` validation.
    pub clock_skew: ConfigDuration,
    /// Map from verified claim key to upstream request header name.
    pub forward_claims_headers: BTreeMap<String, String>,
}

impl Default for JwtAuthConfig {
    fn default() -> Self {
        Self {
            jwks_json: None,
            jwks_url: None,
            jwks_refresh: ConfigDuration::from_secs(300),
            jwks_min_refresh_interval: default_jwks_min_refresh(),
            allowed_algorithms: default_jwt_algorithms(),
            allow_insecure_http: false,
            allow_private_ips: false,
            issuer: None,
            audience: None,
            required_scopes: Vec::new(),
            clock_skew: ConfigDuration::from_secs(30),
            forward_claims_headers: BTreeMap::new(),
        }
    }
}

/// Action for unauthenticated requests on an OIDC-protected route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcUnauthAction {
    /// Redirect browser navigations to the identity provider (default).
    #[default]
    Redirect,
    /// Always return `401 Unauthorized` for unauthenticated requests.
    Unauthorized401,
}

/// Default OIDC scopes: `["openid", "profile", "email"]`.
#[must_use]
pub fn default_oidc_scopes() -> Vec<String> {
    vec![
        "openid".to_owned(),
        "profile".to_owned(),
        "email".to_owned(),
    ]
}

/// Default OIDC session cookie name (`"vaelway_oidc"`).
#[must_use]
pub fn default_oidc_cookie_name() -> String {
    "vaelway_oidc".to_owned()
}

/// Default OIDC groups claim name (`"groups"`).
#[must_use]
pub fn default_oidc_groups_claim() -> String {
    "groups".to_owned()
}

/// Default OIDC session TTL (8 hours, capped by the ID token `exp` when shorter).
#[must_use]
pub fn default_oidc_ttl() -> ConfigDuration {
    ConfigDuration::from_secs(8 * 3_600)
}

/// OIDC Authorization Code + PKCE (`S256`) configuration for one route or the admin UI.
///
/// Mounted on [`HttpRouteConfig::oidc`] (hot-reloadable) and [`AdminConfig::oidc`]
/// (startup-only). `cookie_secret` seals transaction and session cookies with
/// `ring` AES-256-GCM; it must be at least 32 bytes when the block is enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcConfig {
    /// Enable OIDC for this mount (default `true` when the block is present).
    pub enabled: bool,
    /// Identity provider issuer URL (validated verbatim against discovery).
    pub issuer: String,
    /// OAuth/OIDC client identifier.
    pub client_id: String,
    /// Optional confidential-client secret; absent means a public PKCE client.
    pub client_secret: Option<SecretString>,
    /// Absolute callback URL registered with the `IdP` (e.g. `https://app.example.com/__vaelway/oidc/callback`).
    pub redirect_url: String,
    /// Requested scopes (default `["openid", "profile", "email"]`; must contain `"openid"`).
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Session cookie name (default `"vaelway_oidc"`).
    #[serde(default = "default_oidc_cookie_name")]
    pub cookie_name: String,
    /// Cookie sealing secret (required, at least 32 bytes when enabled).
    pub cookie_secret: SecretString,
    /// Session lifetime (default 8h, capped by ID token `exp`).
    #[serde(default = "default_oidc_ttl")]
    pub session_ttl: ConfigDuration,
    /// What to do with unauthenticated requests (default `Redirect`).
    #[serde(default)]
    pub unauthenticated_action: OidcUnauthAction,
    /// Map from ID-token claim key to upstream request header name forwarded after login.
    #[serde(default)]
    pub forward_claims_headers: BTreeMap<String, String>,
    /// Groups the user must belong to at least one of (empty allows any authenticated user).
    #[serde(default)]
    pub required_groups: Vec<String>,
    /// ID-token claim carrying groups (default `"groups"`).
    #[serde(default = "default_oidc_groups_claim")]
    pub groups_claim: String,
    /// Permit cleartext `http://` issuer/redirect/discovery URLs (default `false`).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Permit private/loopback `IdP` destinations (default `false`).
    #[serde(default)]
    pub allow_private_ips: bool,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            issuer: String::new(),
            client_id: String::new(),
            client_secret: None,
            redirect_url: String::new(),
            scopes: default_oidc_scopes(),
            cookie_name: default_oidc_cookie_name(),
            cookie_secret: SecretString::default(),
            session_ttl: default_oidc_ttl(),
            unauthenticated_action: OidcUnauthAction::default(),
            forward_claims_headers: BTreeMap::new(),
            required_groups: Vec::new(),
            groups_claim: default_oidc_groups_claim(),
            allow_insecure_http: false,
            allow_private_ips: false,
        }
    }
}

/// Named IP/CIDR allow/deny feed configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum IpListConfig {
    /// Static networks declared inline in configuration.
    Inline {
        /// Accepted networks.
        #[serde(default)]
        cidrs: Vec<IpNet>,
        /// Explicit opt-in allowing catch-all `/0` networks.
        #[serde(default)]
        allow_catch_all: bool,
    },
    /// Local text or JSON CIDR file polled on disk.
    File {
        /// Path to the local CIDR/IP list file.
        path: PathBuf,
        /// File polling interval.
        #[serde(default = "default_ip_list_file_poll")]
        poll_interval: ConfigDuration,
        /// Maximum accepted entries.
        #[serde(default = "default_ip_list_max_entries")]
        max_entries: usize,
        /// Minimum required entries.
        #[serde(default)]
        min_entries: usize,
        /// Explicit opt-in allowing catch-all `/0` networks.
        #[serde(default)]
        allow_catch_all: bool,
    },
    /// Remote HTTP/HTTPS feed with SSRF protection and last-known-good persistence.
    Http {
        /// Absolute feed URL (`https://` unless `allow_insecure_http = true`).
        url: String,
        /// Refresh interval.
        #[serde(default = "default_ip_list_http_interval")]
        interval: ConfigDuration,
        /// End-to-end request timeout.
        #[serde(default = "default_ip_list_http_timeout")]
        timeout: ConfigDuration,
        /// Optional secret request headers.
        #[serde(default)]
        headers: BTreeMap<String, SecretString>,
        /// Permit cleartext `http://` URLs.
        #[serde(default)]
        allow_insecure_http: bool,
        /// Permit private/loopback/RFC1918/ULA/CGNAT destinations (never link-local metadata).
        #[serde(default)]
        allow_private_ips: bool,
        /// Maximum HTTP response body size.
        #[serde(default = "default_ip_list_max_bytes")]
        max_bytes: ConfigByteSize,
        /// Maximum accepted entries.
        #[serde(default = "default_ip_list_max_entries")]
        max_entries: usize,
        /// Minimum required entries.
        #[serde(default)]
        min_entries: usize,
        /// Maximum age before last-known-good data is marked stale.
        #[serde(default = "default_ip_list_max_stale")]
        max_stale: ConfigDuration,
        /// Explicit opt-in allowing catch-all `/0` networks.
        #[serde(default)]
        allow_catch_all: bool,
    },
    /// Operator-managed persistent dynamic ban list mutated via the Admin API.
    Api {
        /// Maximum live entries.
        #[serde(default = "default_ip_list_api_max_entries")]
        max_entries: usize,
        /// Optional default entry TTL (`None` means permanent unless specified per ban).
        #[serde(default)]
        default_ttl: Option<ConfigDuration>,
        /// Explicit opt-in allowing catch-all `/0` networks.
        #[serde(default)]
        allow_catch_all: bool,
    },
}

impl IpListConfig {
    /// Returns the [`crate::ip_lists::IpListSourceKind`] corresponding to this variant.
    pub const fn source_kind(&self) -> crate::ip_lists::IpListSourceKind {
        match self {
            Self::Inline { .. } => crate::ip_lists::IpListSourceKind::Inline,
            Self::File { .. } => crate::ip_lists::IpListSourceKind::File,
            Self::Http { .. } => crate::ip_lists::IpListSourceKind::Http,
            Self::Api { .. } => crate::ip_lists::IpListSourceKind::Api,
        }
    }

    /// Returns `true` when this IP list explicitly permits `/0` catch-all networks.
    pub const fn allow_catch_all(&self) -> bool {
        match self {
            Self::Inline {
                allow_catch_all, ..
            }
            | Self::File {
                allow_catch_all, ..
            }
            | Self::Http {
                allow_catch_all, ..
            }
            | Self::Api {
                allow_catch_all, ..
            } => *allow_catch_all,
        }
    }
}

const fn default_ip_list_file_poll() -> ConfigDuration {
    ConfigDuration::from_secs(5)
}

const fn default_ip_list_http_interval() -> ConfigDuration {
    ConfigDuration::from_secs(900)
}

const fn default_ip_list_http_timeout() -> ConfigDuration {
    ConfigDuration::from_secs(30)
}

const fn default_ip_list_max_entries() -> usize {
    250_000
}

const fn default_ip_list_api_max_entries() -> usize {
    50_000
}

const fn default_ip_list_max_bytes() -> ConfigByteSize {
    ConfigByteSize::from_bytes(8 * 1024 * 1024)
}

const fn default_ip_list_max_stale() -> ConfigDuration {
    ConfigDuration::from_secs(86_400)
}

/// Client IP CIDR allow/deny filter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpFilterConfig {
    /// Allowed client CIDRs (when non-empty, client IP must match at least one).
    pub allow: Vec<IpNet>,
    /// Denied client CIDRs (evaluated before `allow`).
    pub deny: Vec<IpNet>,
    /// Named IP lists whose entries are allowed (evaluated with `allow`).
    pub allow_lists: Vec<String>,
    /// Named IP lists whose entries are denied (evaluated before `allow` and `allow_lists`).
    pub deny_lists: Vec<String>,
}

impl IpFilterConfig {
    /// Returns `true` if no inline CIDRs or named lists are configured.
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty()
            && self.deny.is_empty()
            && self.allow_lists.is_empty()
            && self.deny_lists.is_empty()
    }
}

/// HTTP security response headers policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityHeadersConfig {
    /// Emit `Strict-Transport-Security` header on HTTPS responses.
    pub hsts: bool,
    /// `max-age` directive for HSTS in seconds.
    pub hsts_max_age: u64,
    /// Append `includeSubDomains` to HSTS.
    pub hsts_include_subdomains: bool,
    /// `X-Content-Type-Options` header value (e.g., `"nosniff"`).
    pub x_content_type_options: Option<String>,
    /// `X-Frame-Options` header value (e.g., `"DENY"`, `"SAMEORIGIN"`).
    pub x_frame_options: Option<String>,
    /// `Referrer-Policy` header value.
    pub referrer_policy: Option<String>,
    /// `Content-Security-Policy` header value.
    pub content_security_policy: Option<String>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            hsts: true,
            hsts_max_age: 31_536_000,
            hsts_include_subdomains: false,
            x_content_type_options: Some("nosniff".to_owned()),
            x_frame_options: Some("DENY".to_owned()),
            referrer_policy: Some("strict-origin-when-cross-origin".to_owned()),
            content_security_policy: None,
        }
    }
}

fn default_cors_allow_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Route-level Cross-Origin Resource Sharing (CORS) policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CorsConfig {
    /// Whether CORS preflight and response header handling is active (default `true` when present).
    pub enabled: bool,
    /// Allowed origins (`"*"`, `"https://app.example.com"`, or `"https://*.example.com"`).
    pub allow_origins: Vec<String>,
    /// Allowed HTTP methods for preflight responses.
    pub allow_methods: Vec<String>,
    /// Allowed request header names (or `["*"]` when `allow_credentials` is `false`).
    pub allow_headers: Vec<String>,
    /// Response headers exposed to cross-origin callers.
    pub expose_headers: Vec<String>,
    /// Allow credentialed requests (`Access-Control-Allow-Credentials: true`).
    pub allow_credentials: bool,
    /// Preflight cache lifetime (`Access-Control-Max-Age`).
    pub max_age: Option<ConfigDuration>,
    /// Emit `Access-Control-Allow-Private-Network: true` when requested.
    pub allow_private_network: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_origins: Vec::new(),
            allow_methods: default_cors_allow_methods(),
            allow_headers: Vec::new(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age: None,
            allow_private_network: false,
        }
    }
}

/// Dynamic response compression algorithms, in server-preference order by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionAlgorithm {
    /// Zstandard (`Content-Encoding: zstd`).
    Zstd,
    /// Brotli (`Content-Encoding: br`, alias `brotli`).
    #[serde(alias = "brotli")]
    Br,
    /// gzip (`Content-Encoding: gzip`).
    Gzip,
}

impl CompressionAlgorithm {
    /// Returns the `Content-Encoding` / `Accept-Encoding` token for this algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// Zstandard effort level for dynamic compression.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZstdLevel {
    /// Fastest effort (pure-Rust `ruzstd` `Fastest`).
    #[default]
    Fastest,
    /// Default effort (currently mapped to `Fastest` by the pure-Rust encoder).
    Default,
    /// Better ratio (currently mapped to `Fastest` by the pure-Rust encoder).
    Better,
}

/// Dynamic response compression policy.
///
/// Compression is off when the owning `Option<CompressionConfig>` is `None`
/// (the default on routes and on [`GlobalSecurityConfig`]). When a
/// `compression` block is present, `enabled` defaults to `true`.
///
/// # Warning
///
/// Dynamic compression of responses that reflect attacker-controlled input
/// alongside secrets can enable BREACH-style timing side channels. Prefer
/// not enabling this on such authenticated endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionConfig {
    /// Whether dynamic compression is active (default `true` when configured).
    pub enabled: bool,
    /// Candidate algorithms in server-preference order (default `[Zstd, Br, Gzip]`).
    pub algorithms: Vec<CompressionAlgorithm>,
    /// Minimum size before compressing as a [`ConfigByteSize`] (default `1024` bytes); accepts a bare integer or a string such as `"1kib"`.
    pub min_bytes: ConfigByteSize,
    /// gzip effort (`1..=9`, default `4`).
    pub gzip_level: u32,
    /// Brotli quality (`0..=11`, default `4`).
    pub brotli_quality: u32,
    /// Zstandard effort (default `Fastest`).
    pub zstd_level: ZstdLevel,
    /// Additional content types (lowercased types or prefixes) never compressed,
    /// merged with the built-in uncompressible types (default empty).
    pub exclude_content_types: Vec<String>,
}

fn default_compression_algorithms() -> Vec<CompressionAlgorithm> {
    vec![
        CompressionAlgorithm::Zstd,
        CompressionAlgorithm::Br,
        CompressionAlgorithm::Gzip,
    ]
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            algorithms: default_compression_algorithms(),
            min_bytes: ConfigByteSize::from_bytes(1024),
            gzip_level: 4,
            brotli_quality: 4,
            zstd_level: ZstdLevel::Fastest,
            exclude_content_types: Vec::new(),
        }
    }
}

/// Bounded asynchronous traffic mirroring (shadowing) to a shadow service or slot.
///
/// Mirrored requests are fire-and-forget copies of live traffic: they never
/// delay or fail the primary request, never mutate primary deployment,
/// circuit-breaker, or passive-health counters, and never buffer unbounded
/// bodies. `service` may equal the route's own `service` when `slot` targets
/// a staged slot at weight `0`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficMirrorConfig {
    /// Target service name (may equal the route's `service` for staged slots).
    pub service: String,
    /// Optional explicit slot name (e.g. `"green"` at weight `0`).
    pub slot: Option<String>,
    /// Sampling percentage (`0.0..=100.0`, default `100.0`).
    pub percentage: f64,
    /// Per-request shadow send timeout (default `2s`, must be `> 0`).
    pub timeout: ConfigDuration,
    /// Maximum mirrored body bytes (default `1 MiB`); `0` means headers-only
    /// mirroring with an empty body. Never unbounded.
    pub max_body_bytes: ConfigByteSize,
    /// Maximum concurrent in-flight mirrored requests (default `256`,
    /// validated `1..=65_536`); excess requests are dropped, never queued.
    pub max_in_flight: usize,
    /// Header names stripped (case-insensitively) from mirrored requests
    /// (default empty, e.g. `["Authorization", "Cookie"]`).
    pub strip_headers: Vec<String>,
}

impl Default for TrafficMirrorConfig {
    fn default() -> Self {
        Self {
            service: String::new(),
            slot: None,
            percentage: 100.0,
            timeout: ConfigDuration::from_secs(2),
            max_body_bytes: ConfigByteSize::from_bytes(1024 * 1024),
            max_in_flight: 256,
            strip_headers: Vec::new(),
        }
    }
}

/// Validates a [`CompressionConfig`] policy, pushing any issues under `base_path`.
pub fn validate_compression_policy(
    base_path: &str,
    compression: &CompressionConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    if compression.enabled {
        if compression.algorithms.is_empty() {
            issues.push(ValidationIssue::new(
                format!("{base_path}.algorithms"),
                "algorithms cannot be empty when compression is enabled",
            ));
        }
        let mut seen: Vec<CompressionAlgorithm> = Vec::new();
        for (idx, algorithm) in compression.algorithms.iter().enumerate() {
            if seen.contains(algorithm) {
                issues.push(ValidationIssue::new(
                    format!("{base_path}.algorithms[{idx}]"),
                    "duplicate compression algorithm",
                ));
            } else {
                seen.push(*algorithm);
            }
        }
    }
    if !(1..=9).contains(&compression.gzip_level) {
        issues.push(ValidationIssue::new(
            format!("{base_path}.gzip_level"),
            "gzip_level must be between 1 and 9",
        ));
    }
    if compression.brotli_quality > 11 {
        issues.push(ValidationIssue::new(
            format!("{base_path}.brotli_quality"),
            "brotli_quality must be between 0 and 11",
        ));
    }
    for (idx, entry) in compression.exclude_content_types.iter().enumerate() {
        if entry.is_empty()
            || entry
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            issues.push(ValidationIssue::new(
                format!("{base_path}.exclude_content_types[{idx}]"),
                "exclude_content_types entries must be non-empty without whitespace",
            ));
        }
    }
}

/// Parsed `http://` or `https://` origin components (`scheme`, `host`, optional `port`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorsOrigin<'a> {
    /// Origin scheme (`"http"` or `"https"`).
    pub scheme: &'a str,
    /// Origin host (may begin with `"*."` when parsed as an allow-origin pattern).
    pub host: &'a str,
    /// Explicit port if present.
    pub port: Option<u16>,
}

/// Parses an `http://` or `https://` origin (or wildcard-subdomain pattern when `allow_wildcard` is `true`).
#[must_use]
pub fn parse_cors_origin(raw: &str, allow_wildcard: bool) -> Option<CorsOrigin<'_>> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }

    let (scheme, authority) = if raw
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        (&raw[..5], &raw[8..])
    } else if raw
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        (&raw[..4], &raw[7..])
    } else {
        return None;
    };

    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }

    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        let inner = &authority[1..end];
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let rest = &authority[end + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            Some(parse_cors_port_digits(rest.strip_prefix(':')?)?)
        };
        return Some(CorsOrigin { scheme, host, port });
    }

    if authority.contains('[') || authority.contains(']') {
        return None;
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(parse_cors_port_digits(p)?)),
        None => (authority, None),
    };

    if host.is_empty() {
        return None;
    }

    if host.contains('*') {
        if !allow_wildcard {
            return None;
        }
        let suffix = host.strip_prefix("*.")?;
        if suffix.contains('*') || !suffix.contains('.') || !is_valid_cors_host_labels(suffix) {
            return None;
        }
    } else if !is_valid_cors_host_labels(host) {
        return None;
    }

    Some(CorsOrigin { scheme, host, port })
}

/// Returns `true` if `pattern` is `"*"` or a valid CORS origin / wildcard-subdomain pattern.
#[must_use]
pub fn is_valid_cors_origin_pattern(pattern: &str) -> bool {
    pattern == "*" || parse_cors_origin(pattern, true).is_some()
}

fn parse_cors_port_digits(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = raw.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn is_valid_cors_host_labels(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Global security defaults applied across L7 proxy traffic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalSecurityConfig {
    /// Trusted downstream proxy CIDRs whose `Forwarded`/`X-Forwarded-*` headers are preserved.
    pub trusted_proxies: Vec<IpNet>,
    /// Named IP lists whose entries are treated as trusted downstream proxies.
    pub trusted_proxies_lists: Vec<String>,
    /// Optional global edge IP allow/deny filter applied across listeners/routes.
    pub ip_filter: Option<IpFilterConfig>,
    /// Evaluate global `ip_filter` using forwarded client IP when behind a trusted proxy (`false` = direct peer IP / pre-TLS drop).
    pub ip_filter_use_forwarded_ip: bool,
    /// Default request body size limit when a route does not override `max_body_bytes`.
    pub default_max_body_bytes: ConfigByteSize,
    /// Optional global default dynamic compression policy (hot-reloadable),
    /// applied when a route's own `compression` is `None`. `None` (default) is off.
    pub compression: Option<CompressionConfig>,
}

impl Default for GlobalSecurityConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            trusted_proxies_lists: Vec::new(),
            ip_filter: None,
            ip_filter_use_forwarded_ip: false,
            default_max_body_bytes: ConfigByteSize::from_bytes(10_000_000),
            compression: None,
        }
    }
}

/// L4 TCP / protocol-aware TLS service configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpServiceConfig {
    /// Key referencing a [`ListenerConfig`] with `ListenerProtocol::Tcp`.
    pub listener: String,
    /// L4 forwarding / protocol-aware TLS mode.
    pub mode: TcpTlsMode,
    /// Optional SNI hostnames matched in `raw_tls` / `sni_passthrough` modes.
    pub sni: Vec<String>,
    /// Load-balancing algorithm across TCP upstreams.
    pub lb: LbAlgorithm,
    /// Backend TCP endpoints.
    pub upstreams: Vec<UpstreamConfig>,
    /// Upstream TLS re-encryption settings.
    pub upstream_tls: UpstreamTlsConfig,
    /// Optional outbound PROXY protocol header version sent on fresh upstream TCP connections.
    pub proxy_protocol_out: Option<ProxyProtocolVersion>,
    /// Reject plaintext clients in `postgres` / `mysql` / `raw_tls` modes when `true`.
    pub require_tls: bool,
    /// Optional TCP connect health check configuration.
    pub health_check: Option<TcpHealthCheckConfig>,
    /// Optional client CIDR/named-list allow/deny filter evaluated pre-TLS.
    pub ip_filter: Option<IpFilterConfig>,
    /// TCP upstream connect timeout.
    pub connect_timeout: ConfigDuration,
    /// Idle connection timeout.
    pub idle_timeout: ConfigDuration,
}

impl Default for TcpServiceConfig {
    fn default() -> Self {
        Self {
            listener: String::new(),
            mode: TcpTlsMode::Tcp,
            sni: Vec::new(),
            lb: LbAlgorithm::RoundRobin,
            upstreams: Vec::new(),
            upstream_tls: UpstreamTlsConfig::default(),
            proxy_protocol_out: None,
            require_tls: true,
            health_check: None,
            ip_filter: None,
            connect_timeout: ConfigDuration::from_secs(5),
            idle_timeout: ConfigDuration::from_secs(300),
        }
    }
}

/// L4 TCP/TLS operating mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpTlsMode {
    /// Plain L4 TCP forwarding.
    #[default]
    Tcp,
    /// Direct TLS termination (Redis/Valkey/NATS/generic TLS TCP).
    RawTls,
    /// Redis/Valkey TLS termination semantics.
    Redis,
    /// Peek `ClientHello` SNI without terminating TLS.
    SniPassthrough,
    /// PostgreSQL `SSLRequest`, `GSSENCRequest`, and PG17 direct TLS (`0x16`).
    Postgres,
    /// MySQL `HandshakeV10` `CLIENT_SSL` + `SSLRequest` STARTTLS + sequence-ID sync.
    Mysql,
}

/// Active TCP connect health probe settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpHealthCheckConfig {
    /// Probe interval.
    pub interval: ConfigDuration,
    /// Connect timeout per probe.
    pub timeout: ConfigDuration,
    /// Consecutive successes required to mark healthy.
    pub healthy_threshold: u32,
    /// Consecutive failures required to mark unhealthy.
    pub unhealthy_threshold: u32,
}

impl Default for TcpHealthCheckConfig {
    fn default() -> Self {
        Self {
            interval: ConfigDuration::from_secs(10),
            timeout: ConfigDuration::from_secs(2),
            healthy_threshold: 2,
            unhealthy_threshold: 3,
        }
    }
}

/// Upstream TLS client settings for L7 HTTPS/gRPC and L4 re-encryption.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamTlsConfig {
    /// Whether TLS is used when connecting to the upstream.
    pub enabled: bool,
    /// Explicit TLS SNI server name override.
    pub server_name: Option<String>,
    /// Skip upstream certificate verification (unsafe; dev/testing only).
    pub insecure_skip_verify: bool,
    /// Custom PEM CA bundle for verifying upstream certificates.
    pub ca_pem: Option<PathBuf>,
    /// Client certificate PEM path for upstream mTLS.
    pub client_cert_pem: Option<PathBuf>,
    /// Client private key PEM path for upstream mTLS.
    pub client_key_pem: Option<PathBuf>,
    /// Use PostgreSQL 17 direct TLS (`sslnegotiation=direct`) instead of `SSLRequest` when connecting upstream.
    pub postgres_direct: bool,
}

/// Server-side TLS configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Certificate persistence backend.
    pub store: CertStoreConfig,
    /// Generate an ephemeral self-signed fallback cert when no matching cert exists.
    pub fallback_self_signed: bool,
    /// Local development CA configuration.
    pub dev_ca: DevCaConfig,
    /// Client CA PEM file for downstream mTLS verification.
    pub client_ca_pem: Option<PathBuf>,
    /// Require valid client certificates on TLS listeners.
    pub require_client_cert: bool,
    /// Minimum accepted TLS protocol version.
    pub min_version: TlsVersion,
    /// Static PEM certificate/key pairs loaded at startup.
    pub static_certs: Vec<StaticCertEntry>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            store: CertStoreConfig::default(),
            fallback_self_signed: false,
            dev_ca: DevCaConfig::default(),
            client_ca_pem: None,
            require_client_cert: false,
            min_version: TlsVersion::Tls12,
            static_certs: Vec::new(),
        }
    }
}

/// Certificate storage backend configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CertStoreConfig {
    /// Atomic filesystem certificate store with optional `neotales-age` encryption at rest.
    File {
        /// Directory where certificate bundles and metadata are stored.
        dir: PathBuf,
        /// Encrypt private keys at rest using `neotales-age`.
        #[serde(default)]
        age_encrypt: bool,
        /// Public age recipient string used when encrypting private keys.
        #[serde(default)]
        age_recipient: Option<String>,
        /// Path to age identity file used to decrypt private keys.
        #[serde(default)]
        age_identity_file: Option<PathBuf>,
    },
    /// Ephemeral in-memory certificate store (primarily for tests).
    Memory,
}

impl Default for CertStoreConfig {
    fn default() -> Self {
        Self::File {
            dir: PathBuf::from("./vaelway-state/certs"),
            age_encrypt: false,
            age_recipient: None,
            age_identity_file: None,
        }
    }
}

/// Local development Certificate Authority settings (`neotales-x509`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DevCaConfig {
    /// Enable automatic local dev CA generation/signing.
    pub enabled: bool,
    /// Common Name (CN) for the local dev root CA.
    pub common_name: String,
    /// Root CA validity period in days.
    pub validity_days: u32,
    /// Leaf certificate validity period in days.
    pub leaf_validity_days: u32,
}

impl Default for DevCaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            common_name: "Vaelway Local Dev CA".to_owned(),
            validity_days: 365,
            leaf_validity_days: 90,
        }
    }
}

/// Static certificate file entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticCertEntry {
    /// Domain patterns covered by this certificate.
    pub domains: Vec<String>,
    /// Path to leaf/chain PEM file.
    pub cert_pem: PathBuf,
    /// Path to PKCS#8 private key PEM file.
    pub key_pem: PathBuf,
}

/// Minimum supported TLS protocol version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    /// TLS 1.2 and TLS 1.3.
    #[default]
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

/// Default for boolean fields that default to `true` (e.g. on-demand `allow_private_ips`).
#[must_use]
pub fn default_true() -> bool {
    true
}

/// Default `ask_timeout` for on-demand TLS (3s).
#[must_use]
pub fn default_ask_timeout() -> ConfigDuration {
    ConfigDuration::from_secs(3)
}

/// Default `issuance_timeout` for on-demand TLS (20s).
#[must_use]
pub fn default_issuance_timeout() -> ConfigDuration {
    ConfigDuration::from_secs(20)
}

/// Default `negative_cache_ttl` for on-demand TLS (5m).
#[must_use]
pub fn default_negative_cache_ttl() -> ConfigDuration {
    ConfigDuration::from_secs(300)
}

/// Default maximum stored certificates before on-demand issuance is refused (10,000).
#[must_use]
#[allow(dead_code)]
pub const fn default_on_demand_max_certs() -> usize {
    10_000
}

/// Default maximum concurrent on-demand issuances (4).
#[must_use]
pub const fn default_on_demand_max_concurrent() -> usize {
    4
}

/// Default on-demand issuance rate limit per minute (20).
#[must_use]
pub const fn default_on_demand_rate_per_min() -> u32 {
    20
}

/// On-demand TLS (`ask` hook) settings, hot-reloadable under [`AcmeConfig::on_demand`].
///
/// When enabled, an uncached SNI is approved only by the `ask` endpoint
/// (`GET {ask_url}?domain={sni}`, HTTP 200 only) and/or the static
/// `allowed_domain_suffixes` guard, then a certificate is issued via ACME
/// (or the Dev CA) during the TLS handshake. Without at least one of
/// `ask_url`/`allowed_domain_suffixes`, unbounded open-internet issuance is
/// impossible by validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OnDemandTlsConfig {
    /// Enable on-demand issuance for uncached SNIs (default `true` when block present).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// HTTPS `ask` endpoint queried as `GET {ask_url}?domain={percent-encoded SNI}`.
    pub ask_url: Option<String>,
    /// Static domain guard: exact hostnames or leading-dot suffixes (e.g. `".customers.example.com"`).
    #[serde(default)]
    pub allowed_domain_suffixes: Vec<String>,
    /// Permit cleartext `http://` `ask_url` (default `false`).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Permit private/loopback `ask` destinations (default `true` for local sidecars).
    /// Link-local metadata (`169.254.0.0/16`, `fe80::/10`) is always blocked.
    #[serde(default = "default_true")]
    pub allow_private_ips: bool,
    /// Timeout for the `ask` HTTP call (default 3s).
    #[serde(default = "default_ask_timeout")]
    pub ask_timeout: ConfigDuration,
    /// Overall budget for `ask` + issuance (default 20s).
    #[serde(default = "default_issuance_timeout")]
    pub issuance_timeout: ConfigDuration,
    /// How long a denied SNI stays negative-cached (default 5m).
    #[serde(default = "default_negative_cache_ttl")]
    pub negative_cache_ttl: ConfigDuration,
    /// Maximum certificates allowed in the store before refusing new on-demand certs (default 10,000).
    #[serde(default = "default_on_demand_max_certs")]
    pub max_certificates: usize,
    /// Maximum concurrent on-demand issuances (default 4).
    #[serde(default = "default_on_demand_max_concurrent")]
    pub max_concurrent_issuances: usize,
    /// Maximum on-demand issuances started per minute (default 20).
    #[serde(default = "default_on_demand_rate_per_min")]
    pub rate_limit_per_minute: u32,
}

impl Default for OnDemandTlsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ask_url: None,
            allowed_domain_suffixes: Vec::new(),
            allow_insecure_http: false,
            allow_private_ips: true,
            ask_timeout: default_ask_timeout(),
            issuance_timeout: default_issuance_timeout(),
            negative_cache_ttl: default_negative_cache_ttl(),
            max_certificates: default_on_demand_max_certs(),
            max_concurrent_issuances: default_on_demand_max_concurrent(),
            rate_limit_per_minute: default_on_demand_rate_per_min(),
        }
    }
}

/// ACME RFC 8555 automated certificate management settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeConfig {
    /// Enable automated ACME issuance and renewal.
    pub enabled: bool,
    /// ACME directory URL (defaults to Let's Encrypt v2 production).
    pub directory_url: String,
    /// Contact email address for ACME account registration.
    pub email: Option<String>,
    /// Explicit acceptance of the ACME CA Terms of Service.
    pub agree_tos: bool,
    /// Preferred ACME challenge type (`http-01`, `tls-alpn-01`, or `dns-01`).
    pub challenge: AcmeChallengeType,
    /// DNS-01 provider credentials and propagation policy.
    pub dns: Option<AcmeDnsConfig>,
    /// Explicit list of domains to manage certificates for.
    pub domains: Vec<String>,
    /// Renew certificates when fewer than this many days remain.
    pub renew_before_days: u32,
    /// Background renewal check interval.
    pub check_interval: ConfigDuration,
    /// Optional custom CA PEM bundle for staging/private ACME servers.
    pub custom_ca_pem: Option<PathBuf>,
    /// External Account Binding (EAB) Key ID.
    pub eab_kid: Option<String>,
    /// External Account Binding (EAB) base64url HMAC key.
    pub eab_hmac_key: Option<SecretString>,
    /// Optional on-demand TLS (`ask` hook) settings (hot-reloadable).
    #[serde(default)]
    pub on_demand: Option<OnDemandTlsConfig>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            directory_url: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            email: None,
            agree_tos: false,
            challenge: AcmeChallengeType::Http01,
            dns: None,
            domains: Vec::new(),
            renew_before_days: 30,
            check_interval: ConfigDuration::from_secs(6 * 3_600),
            custom_ca_pem: None,
            eab_kid: None,
            eab_hmac_key: None,
            on_demand: None,
        }
    }
}

/// ACME challenge validation method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeChallengeType {
    /// HTTP-01 challenge served under `/.well-known/acme-challenge/{token}`.
    #[default]
    #[serde(rename = "http-01", alias = "http01")]
    Http01,
    /// TLS-ALPN-01 challenge (RFC 8737) negotiated via ALPN `acme-tls/1`.
    #[serde(rename = "tls-alpn-01", alias = "tls-alpn01", alias = "tls_alpn01")]
    TlsAlpn01,
    /// DNS TXT challenge supporting wildcard certificates (RFC 8555 §8.4).
    #[serde(rename = "dns-01", alias = "dns01")]
    Dns01,
}

/// Control-plane Admin REST API configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    /// Local dashboard accounts; passwords must be Argon2id PHC hashes.
    pub users: Vec<AdminUserConfig>,
    /// Persistent session signing secret; absent means sessions expire on restart.
    pub session_secret: Option<SecretString>,
    /// Session lifetime (60 seconds through 30 days).
    pub session_ttl: ConfigDuration,
    /// Explicitly trusted identity-forwarding proxy.
    pub trusted_proxy: Option<TrustedProxyAuthConfig>,
    /// Enable the Admin HTTP server.
    pub enabled: bool,
    /// Bind address (defaults to loopback `127.0.0.1:9090`).
    pub bind: SocketAddr,
    /// Static Bearer / `X-API-Key` tokens permitted on `/api/v1/*`.
    pub bearer_tokens: Vec<SecretString>,
    /// Optional JWT/JWKS authentication for `/api/v1/*` (RS256/ES256/ES384/EdDSA).
    pub jwt: Option<JwtAuthConfig>,
    /// Optional OIDC Authorization Code + PKCE (`S256`) SSO for the dashboard (startup-only).
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    /// Optional client IP allow/deny filter for the Admin listener (startup-only).
    pub ip_filter: Option<IpFilterConfig>,
    /// Explicit opt-out allowing unauthenticated Admin API on non-loopback addresses.
    pub allow_insecure_no_auth: bool,
    /// Prometheus exposition path.
    pub metrics_path: String,
    /// Optional JSONL tamper-evident audit log output path.
    pub audit_log_path: Option<PathBuf>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            session_secret: None,
            session_ttl: ConfigDuration::from_secs(8 * 3_600),
            trusted_proxy: None,
            enabled: false,
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090),
            bearer_tokens: Vec::new(),
            jwt: None,
            oidc: None,
            ip_filter: None,
            allow_insecure_no_auth: false,
            metrics_path: "/metrics".to_owned(),
            audit_log_path: None,
        }
    }
}

impl AdminConfig {
    /// Validates local accounts, sessions, and trusted-proxy settings for embedding.
    pub fn validate_auth_settings(&self) -> Result<(), Vec<ValidationIssue>> {
        let mut issues = Vec::new();
        validate_admin_sessions(self, &mut issues);
        if let Some(oidc) = &self.oidc {
            if oidc.enabled {
                validate_oidc_config(oidc, "admin.oidc", true, &mut issues);
            } else {
                validate_oidc_redacted_secrets(oidc, "admin.oidc", &mut issues);
            }
        }
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }
}

/// A DB-less local administrator account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminUserConfig {
    /// Printable, whitespace-free account name.
    pub username: String,
    /// Argon2id PHC password hash.
    pub password_hash: SecretString,
    /// Roles carried in signed session claims.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Trust boundary for an identity-forwarding reverse proxy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustedProxyAuthConfig {
    /// Enable proxy authentication.
    pub enabled: bool,
    /// Allowed direct peer networks; catch-all networks are forbidden.
    pub trusted_cidrs: Vec<IpNet>,
    /// Named IP lists whose entries are accepted as direct trusted proxy peers.
    pub trusted_lists: Vec<String>,
    /// Header carrying the authenticated username.
    pub user_header: String,
    /// Optional comma/whitespace-separated group header.
    pub groups_header: Option<String>,
    /// At least one of these groups must be present.
    pub required_groups: Vec<String>,
    /// Optional header carrying a shared credential.
    pub shared_secret_header: Option<String>,
    /// Shared credential, paired with its header.
    pub shared_secret: Option<SecretString>,
}

impl Default for TrustedProxyAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted_cidrs: Vec::new(),
            trusted_lists: Vec::new(),
            user_header: "X-Forwarded-User".to_owned(),
            groups_header: None,
            required_groups: Vec::new(),
            shared_secret_header: None,
            shared_secret: None,
        }
    }
}

/// Checks the strict Argon2id PHC structure without performing a password hash.
pub fn is_argon2id_phc(value: &str) -> bool {
    let parts: Vec<_> = value.split('$').collect();
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" {
        return false;
    }
    let number = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u32>().is_ok_and(|n| n > 0)
    };
    if !parts[2].strip_prefix("v=").is_some_and(number) {
        return false;
    }
    let params: Vec<_> = parts[3].split(',').collect();
    if params.len() != 3
        || !params
            .iter()
            .zip(["m=", "t=", "p="])
            .all(|(p, prefix)| p.strip_prefix(prefix).is_some_and(number))
    {
        return false;
    }
    parts[4..].iter().all(|p| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

/// Embedded Web Dashboard UI settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DashboardConfig {
    /// Serve the embedded single-binary Dashboard UI when `admin.enabled` is true.
    pub enabled: bool,
    /// URL base path where the dashboard is mounted.
    pub base_path: String,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            base_path: "/ui".to_owned(),
        }
    }
}

/// Docker Engine label discovery provider configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerProviderConfig {
    /// Docker API version; absent or `auto` negotiates with the daemon.
    pub api_version: Option<String>,
    /// Enable Docker container label discovery.
    pub enabled: bool,
    /// Docker Engine socket or HTTP endpoint.
    pub endpoint: String,
    /// Label prefix scanned on containers (default `"vaelway"`).
    pub label_prefix: String,
    /// Expose containers even when `<prefix>.enable=true` is omitted (unless `false`).
    pub exposed_by_default: bool,
    /// Preferred Docker network name when resolving container IPs.
    pub network: Option<String>,
    /// Fallback container resync polling interval.
    pub poll_fallback_interval: ConfigDuration,
}

impl Default for DockerProviderConfig {
    fn default() -> Self {
        Self {
            api_version: None,
            enabled: false,
            endpoint: "unix:///var/run/docker.sock".to_owned(),
            label_prefix: "vaelway".to_owned(),
            exposed_by_default: false,
            network: None,
            poll_fallback_interval: ConfigDuration::from_secs(30),
        }
    }
}

/// Logging, Prometheus, and OpenTelemetry configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservabilityConfig {
    /// Global log filter directive (e.g., `"info"`, `"vaelway_proxy=debug,info"`).
    pub log_level: String,
    /// Structured access log file settings.
    pub access_log: FileLogConfig,
    /// Error/diagnostic log file settings.
    pub error_log: FileLogConfig,
    /// Enable Prometheus metrics recording and `/metrics` rendering.
    pub prometheus_enabled: bool,
    /// OpenTelemetry OTLP/HTTP trace export configuration.
    pub otel: OtelConfig,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_level: "info".to_owned(),
            access_log: FileLogConfig {
                enabled: false,
                path: PathBuf::from("./vaelway-state/logs/access.log"),
                format: LogFormat::Json,
                rotation: LogRotation::Daily,
            },
            error_log: FileLogConfig {
                enabled: false,
                path: PathBuf::from("./vaelway-state/logs/error.log"),
                format: LogFormat::Json,
                rotation: LogRotation::Daily,
            },
            prometheus_enabled: true,
            otel: OtelConfig::default(),
        }
    }
}

/// File log output configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileLogConfig {
    /// Whether this log file sink is active.
    pub enabled: bool,
    /// Output log file path.
    pub path: PathBuf,
    /// Log line serialization format.
    pub format: LogFormat,
    /// File rotation cadence.
    pub rotation: LogRotation,
}

impl Default for FileLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::from("./vaelway-state/logs/vaelway.log"),
            format: LogFormat::Json,
            rotation: LogRotation::Daily,
        }
    }
}

/// Access/error log line format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Structured JSON lines.
    #[default]
    Json,
    /// Apache/Nginx Combined Log Format.
    Combined,
}

/// Log file rotation cadence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogRotation {
    /// Rotate once per UTC day.
    #[default]
    Daily,
    /// Rotate once per UTC hour.
    Hourly,
    /// Never rotate log files.
    Never,
}

/// OpenTelemetry OTLP/HTTP trace export settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OtelConfig {
    /// Enable OTLP/HTTP JSON trace span export.
    pub enabled: bool,
    /// Reported `service.name` resource attribute.
    pub service_name: String,
    /// OTLP/HTTP collector endpoint URL (e.g., `"http://127.0.0.1:4318/v1/traces"`).
    pub endpoint: Option<String>,
    /// Head-based sampling ratio (`0.0..=1.0`).
    pub sample_rate: f64,
    /// Maximum flush interval for batched span exports.
    pub export_interval: ConfigDuration,
    /// Maximum spans buffered per export batch.
    pub batch_size: usize,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: "vaelway".to_owned(),
            endpoint: None,
            sample_rate: 1.0,
            export_interval: ConfigDuration::from_secs(5),
            batch_size: 128,
        }
    }
}

/// Performs lexical RFC 3986 dot-segment normalization on an HTTP request path.
///
/// Collapses redundant slashes, strips `.` segments, resolves `..` segments without
/// escaping root `/`, and treats percent-encoded dot segments (`%2e` / `%2E`) identically
/// to prevent path-traversal bypasses before routing and prefix stripping.
pub fn normalize_http_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }

    let mut stack: Vec<&str> = Vec::new();
    let mut ends_with_slash_like = false;

    for raw_seg in path.split('/') {
        if raw_seg.is_empty() {
            ends_with_slash_like = true;
            continue;
        }
        let seg = without_path_parameters(raw_seg);
        if is_single_dot_segment(seg) {
            ends_with_slash_like = true;
            continue;
        }
        if is_double_dot_segment(seg) {
            stack.pop();
            ends_with_slash_like = true;
            continue;
        }
        stack.push(raw_seg);
        ends_with_slash_like = false;
    }

    if stack.is_empty() {
        return "/".to_owned();
    }

    let mut out = String::with_capacity(path.len().max(1));
    for seg in stack {
        out.push('/');
        out.push_str(seg);
    }
    if ends_with_slash_like {
        out.push('/');
    }
    out
}

fn is_single_dot_segment(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

fn without_path_parameters(seg: &str) -> &str {
    let end = seg
        .as_bytes()
        .iter()
        .enumerate()
        .find_map(|(i, b)| {
            (*b == b';'
                || (*b == b'%'
                    && seg
                        .get(i..i + 3)
                        .is_some_and(|s| s.eq_ignore_ascii_case("%3b"))))
            .then_some(i)
        })
        .unwrap_or(seg.len());
    &seg[..end]
}

/// Rejects ambiguous separators, NULs and invalid escapes before lexical normalization.
pub fn normalize_http_path_strict(raw: &str) -> Result<String, VaelwayError> {
    let invalid = || VaelwayError::Config("invalid or ambiguous HTTP path encoding".to_owned());
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' || b == 0 {
            return Err(invalid());
        }
        if b == b'%' {
            let escape = raw.get(i + 1..i + 3).ok_or_else(invalid)?;
            let value = u8::from_str_radix(escape, 16).map_err(|_| invalid())?;
            if matches!(value, 0 | b'/' | b'\\') {
                return Err(invalid());
            }
            decoded.push(value);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }
    // Also rejects invalid/overlong percent-encoded UTF-8.
    std::str::from_utf8(&decoded).map_err(|_| invalid())?;
    Ok(normalize_http_path(raw))
}

/// Case-insensitive exact, universal, or strictly single-label wildcard host match.
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if pattern == "*" || host.eq_ignore_ascii_case(pattern) {
        return true;
    }
    pattern.strip_prefix("*.").is_some_and(|parent| {
        host.split_once('.')
            .is_some_and(|(label, suffix)| !label.is_empty() && suffix.eq_ignore_ascii_case(parent))
    })
}

fn is_double_dot_segment(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

fn validate_listeners(
    listeners: &BTreeMap<String, ListenerConfig>,
    security: &GlobalSecurityConfig,
    ip_lists: &BTreeMap<String, IpListConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    let mut seen_binds: HashMap<SocketAddr, &str> = HashMap::new();

    for (name, listener) in listeners {
        if name.trim().is_empty() {
            issues.push(ValidationIssue::new(
                "listeners",
                "listener name cannot be empty",
            ));
        }

        if let Some(prev) = seen_binds.insert(listener.bind, name.as_str()) {
            issues.push(ValidationIssue::new(
                format!("listeners.{name}.bind"),
                format!(
                    "socket address {} conflicts with listener '{prev}'",
                    listener.bind
                ),
            ));
        }

        match listener.protocol {
            ListenerProtocol::Http => {
                if listener.h2c && listener.tls {
                    issues.push(ValidationIssue::new(
                        format!("listeners.{name}"),
                        "http listener cannot enable both 'h2c' and 'tls'",
                    ));
                }
            }
            ListenerProtocol::Https => {
                if !listener.tls {
                    issues.push(ValidationIssue::new(
                        format!("listeners.{name}.tls"),
                        "https listener must have 'tls = true'",
                    ));
                }
                if listener.h2c {
                    issues.push(ValidationIssue::new(
                        format!("listeners.{name}.h2c"),
                        "https listener cannot enable cleartext 'h2c'",
                    ));
                }
            }
            ListenerProtocol::Tcp => {
                if listener.redirect_https_port.is_some() {
                    issues.push(ValidationIssue::new(
                        format!("listeners.{name}.redirect_https_port"),
                        "tcp listener cannot set 'redirect_https_port'",
                    ));
                }
            }
        }

        if listener.proxy_protocol.enabled {
            validate_listener_proxy_protocol(
                name,
                &listener.proxy_protocol,
                security,
                ip_lists,
                issues,
            );
        }

        if let Some(http3) = &listener.http3
            && http3.enabled
        {
            validate_listener_http3(name, listener, http3, issues);
        }
    }

    let mut seen_udp_binds: HashMap<SocketAddr, &str> = HashMap::new();
    for (name, listener) in listeners {
        let Some(http3) = &listener.http3 else {
            continue;
        };
        if !http3.enabled {
            continue;
        }
        let udp_bind = http3.udp_bind.unwrap_or(listener.bind);
        if udp_bind.port() == 0 {
            continue;
        }
        if let Some(prev) = seen_udp_binds.insert(udp_bind, name.as_str()) {
            issues.push(ValidationIssue::new(
                format!("listeners.{name}.http3.udp_bind"),
                format!("UDP socket address {udp_bind} conflicts with listener '{prev}' http3"),
            ));
        }
    }
}

fn validate_listener_http3(
    name: &str,
    listener: &ListenerConfig,
    http3: &Http3Config,
    issues: &mut Vec<ValidationIssue>,
) {
    if listener.protocol != ListenerProtocol::Https || !listener.tls {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.http3"),
            "http3 requires protocol = 'https' and tls = true",
        ));
    }
    if listener.proxy_protocol.enabled {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.http3"),
            "http3 (UDP QUIC) cannot be combined with proxy_protocol on the same listener",
        ));
    }
    if http3.max_concurrent_bidi_streams == 0 {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.http3.max_concurrent_bidi_streams"),
            "max_concurrent_bidi_streams must be greater than zero",
        ));
    }
    if http3.max_idle_timeout.as_duration().is_zero() {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.http3.max_idle_timeout"),
            "max_idle_timeout must be greater than zero",
        ));
    }
    if !(1024..=1_048_576).contains(&http3.max_header_list_size.as_u64()) {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.http3.max_header_list_size"),
            "max_header_list_size must be between 1024 and 1048576 bytes",
        ));
    }
    if http3.max_incoming == 0 {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.http3.max_incoming"),
            "max_incoming must be greater than zero",
        ));
    }
}

fn validate_listener_proxy_protocol(
    name: &str,
    pp: &ProxyProtocolInboundConfig,
    security: &GlobalSecurityConfig,
    ip_lists: &BTreeMap<String, IpListConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    if pp.allow_versions.is_empty() {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.proxy_protocol.allow_versions"),
            "proxy_protocol.allow_versions must include at least one version when enabled",
        ));
    }
    if pp.read_timeout.as_duration().is_zero() {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.proxy_protocol.read_timeout"),
            "proxy_protocol.read_timeout must be greater than zero",
        ));
    }
    if !(16..=65_536).contains(&pp.max_header_bytes.as_u64()) {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.proxy_protocol.max_header_bytes"),
            "proxy_protocol.max_header_bytes must be between 16 and 65536",
        ));
    }
    let inherits_global_proxies = pp.trusted_cidrs.is_empty() && pp.trusted_lists.is_empty();
    if inherits_global_proxies
        && security.trusted_proxies.is_empty()
        && security.trusted_proxies_lists.is_empty()
    {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.proxy_protocol"),
            "proxy_protocol requires at least one trusted CIDR or IP list (either proxy_protocol.trusted_cidrs/trusted_lists or security.trusted_proxies/trusted_proxies_lists)",
        ));
    }
    if pp.trusted_cidrs.iter().any(|net| is_catch_all_net(*net)) {
        issues.push(ValidationIssue::new(
            format!("listeners.{name}.proxy_protocol.trusted_cidrs"),
            "catch-all /0 networks (including IPv4-mapped ::ffff:0.0.0.0/96) are forbidden in proxy_protocol.trusted_cidrs",
        ));
    }
    for (idx, list_name) in pp.trusted_lists.iter().enumerate() {
        if ip_lists
            .get(list_name)
            .is_some_and(IpListConfig::allow_catch_all)
        {
            issues.push(ValidationIssue::new(
                format!("listeners.{name}.proxy_protocol.trusted_lists[{idx}]"),
                format!(
                    "proxy_protocol cannot reference ip_list '{list_name}' with allow_catch_all = true"
                ),
            ));
        }
    }
    if inherits_global_proxies {
        if security
            .trusted_proxies
            .iter()
            .any(|net| is_catch_all_net(*net))
        {
            issues.push(ValidationIssue::new(
                format!("listeners.{name}.proxy_protocol"),
                "catch-all /0 networks (including IPv4-mapped ::ffff:0.0.0.0/96) are forbidden in inherited security.trusted_proxies for proxy_protocol",
            ));
        }
        for list_name in &security.trusted_proxies_lists {
            if ip_lists
                .get(list_name)
                .is_some_and(IpListConfig::allow_catch_all)
            {
                issues.push(ValidationIssue::new(
                    format!("listeners.{name}.proxy_protocol"),
                    format!(
                        "proxy_protocol cannot inherit security.trusted_proxies_lists entry '{list_name}' with allow_catch_all = true"
                    ),
                ));
            }
        }
    }
}

fn validate_services(
    services: &BTreeMap<String, ServiceConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    for (name, svc) in services {
        if name.trim().is_empty() {
            issues.push(ValidationIssue::new(
                "services",
                "service name cannot be empty",
            ));
        }

        if svc.slots.is_empty() {
            if svc.upstreams.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("services.{name}.upstreams"),
                    "service must define at least one upstream or named slot",
                ));
            }
            validate_upstreams(
                &format!("services.{name}.upstreams"),
                &svc.upstreams,
                issues,
            );
        } else {
            if !svc.upstreams.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("services.{name}"),
                    "service cannot specify both 'slots' and top-level 'upstreams'",
                ));
            }
            let mut weight_sum: u32 = 0;
            for (slot_name, slot) in &svc.slots {
                if slot_name.trim().is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("services.{name}.slots"),
                        "slot name cannot be empty",
                    ));
                }
                if slot.weight > 100 {
                    issues.push(ValidationIssue::new(
                        format!("services.{name}.slots.{slot_name}.weight"),
                        format!("slot weight {} exceeds maximum 100", slot.weight),
                    ));
                }
                if slot.weight > 0 && slot.upstreams.is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("services.{name}.slots.{slot_name}.upstreams"),
                        "slot with weight > 0 must define at least one upstream",
                    ));
                }
                validate_upstreams(
                    &format!("services.{name}.slots.{slot_name}.upstreams"),
                    &slot.upstreams,
                    issues,
                );
                weight_sum += u32::from(slot.weight);
            }
            if weight_sum > 100 {
                issues.push(ValidationIssue::new(
                    format!("services.{name}.slots"),
                    format!("sum of slot weights is {weight_sum}, which exceeds 100"),
                ));
            }
        }

        validate_service_policies(name, svc, issues);
    }
}

fn validate_service_policies(name: &str, svc: &ServiceConfig, issues: &mut Vec<ValidationIssue>) {
    if let Some(host) = &svc.upstream_host
        && host.parse::<http::uri::Authority>().is_err()
    {
        issues.push(ValidationIssue::new(
            format!("services.{name}.upstream_host"),
            "invalid HTTP authority",
        ));
    }
    if let Some(rollback) = &svc.auto_rollback {
        if !rollback.error_rate_threshold.is_finite()
            || rollback.error_rate_threshold <= 0.0
            || rollback.error_rate_threshold > 1.0
        {
            issues.push(ValidationIssue::new(
                format!("services.{name}.auto_rollback.error_rate_threshold"),
                "error_rate_threshold must be finite and in (0.0, 1.0]",
            ));
        }
        if rollback.enabled {
            if rollback.eval_interval.0.is_zero() {
                issues.push(ValidationIssue::new(
                    format!("services.{name}.auto_rollback.eval_interval"),
                    "eval_interval must be > 0 when auto_rollback is enabled",
                ));
            } else if rollback.watch_window.0 < rollback.eval_interval.0 {
                issues.push(ValidationIssue::new(
                    format!("services.{name}.auto_rollback.watch_window"),
                    "watch_window must be >= eval_interval",
                ));
            }
        }
    }

    if let Some(hc) = &svc.health_check {
        if http::Method::from_bytes(hc.method.as_bytes()).is_err() {
            issues.push(ValidationIssue::new(
                format!("services.{name}.health_check.method"),
                "invalid HTTP method",
            ));
        }
        if hc
            .host
            .as_ref()
            .is_some_and(|h| h.parse::<http::uri::Authority>().is_err())
        {
            issues.push(ValidationIssue::new(
                format!("services.{name}.health_check.host"),
                "invalid HTTP authority",
            ));
        }
        validate_header_values(
            &hc.headers,
            &format!("services.{name}.health_check.headers"),
            issues,
        );
        if !hc.path.starts_with('/') {
            issues.push(ValidationIssue::new(
                format!("services.{name}.health_check.path"),
                "health check path must start with '/'",
            ));
        }
        if hc.interval.0.is_zero() || hc.timeout.0.is_zero() {
            issues.push(ValidationIssue::new(
                format!("services.{name}.health_check"),
                "health check interval and timeout must be > 0",
            ));
        }
        if hc.healthy_threshold == 0 || hc.unhealthy_threshold == 0 {
            issues.push(ValidationIssue::new(
                format!("services.{name}.health_check"),
                "healthy_threshold and unhealthy_threshold must be >= 1",
            ));
        }
    }

    if let Some(cb) = &svc.circuit_breaker
        && cb.failure_threshold == 0
    {
        issues.push(ValidationIssue::new(
            format!("services.{name}.circuit_breaker.failure_threshold"),
            "failure_threshold must be >= 1",
        ));
    }

    if let Some(bh) = &svc.bulkhead
        && bh.max_in_flight == 0
    {
        issues.push(ValidationIssue::new(
            format!("services.{name}.bulkhead.max_in_flight"),
            "max_in_flight must be >= 1",
        ));
    }
}

fn validate_upstreams(path: &str, upstreams: &[UpstreamConfig], issues: &mut Vec<ValidationIssue>) {
    for (idx, upstream) in upstreams.iter().enumerate() {
        if upstream.address.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("{path}[{idx}].address"),
                "upstream address cannot be empty",
            ));
        }
    }
}

fn validate_header_values(
    headers: &BTreeMap<String, String>,
    path: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    for (name, value) in headers {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err()
            || http::HeaderValue::from_str(value).is_err()
        {
            issues.push(ValidationIssue::new(path, "invalid HTTP header"));
        }
    }
}

/// Returns `true` if `seg` begins with a Windows drive-letter prefix (`[A-Za-z]:`)
/// or (on Windows) parses as anything other than a single normal path component.
pub fn has_windows_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    #[cfg(windows)]
    {
        if drive_prefix {
            return true;
        }
        let mut comps = std::path::Path::new(seg).components();
        !matches!(
            (comps.next(), comps.next()),
            (Some(std::path::Component::Normal(_)), None)
        )
    }
    #[cfg(not(windows))]
    {
        drive_prefix
    }
}

/// Returns `true` when `fallback` is a clean relative file path (`/`-separated, no traversal,
/// no backslashes, no NUL bytes, and no Windows drive-letter prefixes).
pub fn is_clean_file_server_fallback(fallback: &str) -> bool {
    !fallback.is_empty()
        && !fallback.starts_with('/')
        && !fallback.contains('\\')
        && !fallback.contains('\0')
        && !std::path::Path::new(fallback).is_absolute()
        && fallback.split('/').all(|seg| {
            !seg.is_empty() && seg != "." && seg != ".." && !has_windows_drive_prefix(seg)
        })
}

fn validate_file_server(
    base_path: &str,
    file_server: &FileServerConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    if file_server.root.as_os_str().is_empty() || file_server.root.to_string_lossy().contains('\0')
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.root"),
            "file_server.root must be a non-empty directory path",
        ));
    }
    for (idx, entry) in file_server.index.iter().enumerate() {
        if entry.is_empty()
            || entry == "."
            || entry == ".."
            || entry.contains('/')
            || entry.contains('\\')
            || entry.contains('\0')
            || has_windows_drive_prefix(entry)
        {
            issues.push(ValidationIssue::new(
                format!("{base_path}.index[{idx}]"),
                "index entry must be a single plain filename",
            ));
        }
    }
    if let Some(fallback) = &file_server.fallback
        && !is_clean_file_server_fallback(fallback)
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.fallback"),
            "fallback must be a clean relative file path inside root",
        ));
    }
    if file_server.browse {
        issues.push(ValidationIssue::new(
            format!("{base_path}.browse"),
            "directory browsing is not supported in 0.1.0",
        ));
    }
    if let Some(cache_control) = &file_server.cache_control
        && (cache_control.contains('\r')
            || cache_control.contains('\n')
            || http::HeaderValue::from_str(cache_control).is_err())
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.cache_control"),
            "cache_control must be a valid HTTP header value without CR/LF",
        ));
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "route constraints are reviewed together"
)]
fn validate_routes(
    routes: &BTreeMap<String, HttpRouteConfig>,
    services: &BTreeMap<String, ServiceConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    for (name, route) in routes {
        if name.trim().is_empty() {
            issues.push(ValidationIssue::new("routes", "route name cannot be empty"));
        }

        let actions = usize::from(!route.service.is_empty())
            + usize::from(route.respond.is_some())
            + usize::from(route.redirect.is_some())
            + usize::from(route.file_server.is_some());
        if actions != 1 {
            issues.push(ValidationIssue::new(
                format!("routes.{name}"),
                "route must specify exactly one action: service, respond, redirect, or file_server",
            ));
        } else if !route.service.is_empty() && !services.contains_key(&route.service) {
            issues.push(ValidationIssue::new(
                format!("routes.{name}.service"),
                format!("referenced service '{}' does not exist", route.service),
            ));
        }
        if let Some(respond) = &route.respond {
            if !(100..=599).contains(&respond.status) || respond.body.len() > 65_536 {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.respond"),
                    "invalid status or body larger than 65536 bytes",
                ));
            }
            validate_header_values(
                &respond.headers,
                &format!("routes.{name}.respond.headers"),
                issues,
            );
        }
        if let Some(redirect) = &route.redirect
            && (!(300..=399).contains(&redirect.status)
                || redirect.to.trim().is_empty()
                || http::HeaderValue::from_str(&redirect.to).is_err())
        {
            issues.push(ValidationIssue::new(
                format!("routes.{name}.redirect"),
                "redirect requires a valid location and 3xx status",
            ));
        }
        if let Some(file_server) = &route.file_server {
            validate_file_server(&format!("routes.{name}.file_server"), file_server, issues);
        }
        if let Some(auth) = &route.forward_auth {
            let valid = auth.url.parse::<http::Uri>().is_ok_and(|uri| {
                matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some()
            });
            if !valid || auth.timeout.0.is_zero() {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.forward_auth"),
                    "requires an absolute HTTP(S) URL and positive timeout",
                ));
            }
            for header in auth.pass_headers.iter().chain(&auth.copy_headers) {
                if http::HeaderName::from_bytes(header.as_bytes()).is_err() {
                    issues.push(ValidationIssue::new(
                        format!("routes.{name}.forward_auth"),
                        "invalid header name",
                    ));
                }
            }
        }

        for (idx, host) in route.hosts.iter().enumerate() {
            if !is_valid_host_pattern(host) {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.hosts[{idx}]"),
                    format!("invalid host pattern '{host}'"),
                ));
            }
        }

        for (idx, path) in route.paths.iter().enumerate() {
            if !is_valid_route_path(path) {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.paths[{idx}]"),
                    format!(
                        "invalid path pattern '{path}' (must start with '/' and have balanced braces)"
                    ),
                ));
            }
        }

        for (idx, method) in route.methods.iter().enumerate() {
            if http::Method::from_bytes(method.as_bytes()).is_err() {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.methods[{idx}]"),
                    format!("invalid HTTP method '{method}'"),
                ));
            }
        }

        if let Some(retry) = &route.retry {
            if retry.max_attempts == 0 {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.retry.max_attempts"),
                    "retry max_attempts must be >= 1",
                ));
            }
            if retry.base_delay.0 > retry.max_delay.0 {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.retry.base_delay"),
                    "retry base_delay cannot exceed max_delay",
                ));
            }
        }

        if let Some(rl) = &route.rate_limit {
            let has_positive_limit = [rl.per_second, rl.per_minute, rl.per_hour, rl.per_day]
                .into_iter()
                .flatten()
                .any(|v| v > 0);
            if !has_positive_limit {
                issues.push(ValidationIssue::new(
                    format!("routes.{name}.rate_limit"),
                    "rate_limit must set at least one positive limit (per_second, per_minute, per_hour, or per_day)",
                ));
            }
        }

        if let Some(jwt) = &route.jwt_auth {
            validate_jwt_auth(jwt, &format!("routes.{name}.jwt_auth"), issues);
        }
        if let Some(oidc) = &route.oidc {
            if oidc.enabled {
                validate_oidc_config(oidc, &format!("routes.{name}.oidc"), false, issues);
            } else {
                validate_oidc_redacted_secrets(oidc, &format!("routes.{name}.oidc"), issues);
            }
        }

        if let Some(cors) = &route.cors
            && cors.enabled
        {
            validate_cors_policy(&format!("routes.{name}.cors"), cors, issues);
        }
        if let Some(compression) = &route.compression {
            validate_compression_policy(&format!("routes.{name}.compression"), compression, issues);
        }
        if let Some(mirror) = &route.mirror {
            validate_traffic_mirror(
                &format!("routes.{name}.mirror"),
                route,
                mirror,
                services,
                issues,
            );
        }
    }
}

/// Validates a [`TrafficMirrorConfig`] on a route, pushing any issues under `base_path`.
pub fn validate_traffic_mirror(
    base_path: &str,
    route: &HttpRouteConfig,
    mirror: &TrafficMirrorConfig,
    services: &BTreeMap<String, ServiceConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    if route.service.is_empty() {
        issues.push(ValidationIssue::new(
            base_path.to_owned(),
            "mirror only applies to service routes, not respond/redirect/file_server routes",
        ));
    }
    match services.get(&mirror.service) {
        None => {
            issues.push(ValidationIssue::new(
                format!("{base_path}.service"),
                format!("mirror service '{}' does not exist", mirror.service),
            ));
        }
        Some(svc) => {
            if let Some(slot) = &mirror.slot {
                // Services with no explicit slots compile to an implicit
                // "default" slot; otherwise the named slot must exist
                // (weight 0 staged slots are explicitly allowed).
                let exists = if svc.slots.is_empty() {
                    slot == "default"
                } else {
                    svc.slots.contains_key(slot)
                };
                if !exists {
                    issues.push(ValidationIssue::new(
                        format!("{base_path}.slot"),
                        format!(
                            "mirror slot '{slot}' does not exist on service '{}'",
                            mirror.service
                        ),
                    ));
                }
            }
        }
    }
    if !mirror.percentage.is_finite() || !(0.0..=100.0).contains(&mirror.percentage) {
        issues.push(ValidationIssue::new(
            format!("{base_path}.percentage"),
            "mirror percentage must be finite and in [0.0, 100.0]",
        ));
    }
    if mirror.timeout.as_duration().is_zero() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.timeout"),
            "mirror timeout must be > 0",
        ));
    }
    if !(1..=65_536).contains(&mirror.max_in_flight) {
        issues.push(ValidationIssue::new(
            format!("{base_path}.max_in_flight"),
            "mirror max_in_flight must be in 1..=65536",
        ));
    }
    for (idx, header) in mirror.strip_headers.iter().enumerate() {
        if !is_valid_http_header_name(header) {
            issues.push(ValidationIssue::new(
                format!("{base_path}.strip_headers[{idx}]"),
                format!("invalid HTTP header name '{header}'"),
            ));
        }
    }
}

/// Returns `true` if `header` is a valid non-empty HTTP header name without whitespace or `*`.
#[must_use]
pub fn is_valid_http_header_name(header: &str) -> bool {
    header != "*"
        && !header.is_empty()
        && header.trim() == header
        && http::HeaderName::from_bytes(header.as_bytes()).is_ok()
}

/// Validates a [`CorsConfig`] policy, pushing any issues under `base_path`.
pub fn validate_cors_policy(base_path: &str, cors: &CorsConfig, issues: &mut Vec<ValidationIssue>) {
    if cors.allow_origins.is_empty() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.allow_origins"),
            "allow_origins cannot be empty when cors is enabled",
        ));
    }
    if cors.allow_methods.is_empty() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.allow_methods"),
            "allow_methods cannot be empty when cors is enabled",
        ));
    }
    if cors.allow_credentials && cors.allow_origins.iter().any(|origin| origin == "*") {
        issues.push(ValidationIssue::new(
            format!("{base_path}.allow_origins"),
            "allow_origins cannot contain '*' when allow_credentials is true",
        ));
    }
    if cors.allow_credentials && cors.allow_headers.iter().any(|header| header == "*") {
        issues.push(ValidationIssue::new(
            format!("{base_path}.allow_headers"),
            "allow_headers cannot contain '*' when allow_credentials is true",
        ));
    }
    for (idx, origin) in cors.allow_origins.iter().enumerate() {
        if !is_valid_cors_origin_pattern(origin) {
            issues.push(ValidationIssue::new(
                format!("{base_path}.allow_origins[{idx}]"),
                format!("invalid CORS origin pattern '{origin}'"),
            ));
        }
    }
    for (idx, method) in cors.allow_methods.iter().enumerate() {
        if method.is_empty()
            || method.trim() != method
            || http::Method::from_bytes(method.as_bytes()).is_err()
        {
            issues.push(ValidationIssue::new(
                format!("{base_path}.allow_methods[{idx}]"),
                format!("invalid HTTP method '{method}'"),
            ));
        }
    }
    for (idx, header) in cors.allow_headers.iter().enumerate() {
        if header != "*" && !is_valid_http_header_name(header) {
            issues.push(ValidationIssue::new(
                format!("{base_path}.allow_headers[{idx}]"),
                format!("invalid HTTP header name '{header}'"),
            ));
        }
    }
    for (idx, header) in cors.expose_headers.iter().enumerate() {
        if !is_valid_http_header_name(header) {
            issues.push(ValidationIssue::new(
                format!("{base_path}.expose_headers[{idx}]"),
                format!("invalid HTTP header name '{header}'"),
            ));
        }
    }
}

fn validate_tcp_services(
    tcp_services: &BTreeMap<String, TcpServiceConfig>,
    listeners: &BTreeMap<String, ListenerConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    for listener in listeners.keys() {
        let services: Vec<_> = tcp_services
            .values()
            .filter(|s| &s.listener == listener)
            .collect();
        if services.len() > 1
            && services.iter().any(|s| {
                s.sni.is_empty()
                    || !matches!(
                        s.mode,
                        TcpTlsMode::RawTls | TcpTlsMode::Redis | TcpTlsMode::SniPassthrough
                    )
            })
        {
            issues.push(ValidationIssue::new(
                format!("listeners.{listener}"),
                "multiple TCP services require SNI-dispatchable TLS modes and explicit SNI patterns",
            ));
        }
    }
    for (name, tcp) in tcp_services {
        if !tcp.sni.is_empty()
            && !matches!(
                tcp.mode,
                TcpTlsMode::RawTls | TcpTlsMode::Redis | TcpTlsMode::SniPassthrough
            )
        {
            issues.push(ValidationIssue::new(
                format!("tcp_services.{name}.sni"),
                "SNI dispatch requires an immediate TLS ClientHello, not a database startup or plaintext protocol",
            ));
        }
        if name.trim().is_empty() {
            issues.push(ValidationIssue::new(
                "tcp_services",
                "tcp service name cannot be empty",
            ));
        }

        if tcp.listener.trim().is_empty() {
            issues.push(ValidationIssue::new(
                format!("tcp_services.{name}.listener"),
                "tcp service must reference a listener",
            ));
        } else if let Some(listener) = listeners.get(&tcp.listener) {
            if listener.protocol != ListenerProtocol::Tcp {
                issues.push(ValidationIssue::new(
                    format!("tcp_services.{name}.listener"),
                    format!(
                        "listener '{}' has protocol {:?}, expected Tcp",
                        tcp.listener, listener.protocol
                    ),
                ));
            }
        } else {
            issues.push(ValidationIssue::new(
                format!("tcp_services.{name}.listener"),
                format!("referenced listener '{}' does not exist", tcp.listener),
            ));
        }

        if tcp.upstreams.is_empty() {
            issues.push(ValidationIssue::new(
                format!("tcp_services.{name}.upstreams"),
                "tcp service must define at least one upstream",
            ));
        } else {
            validate_upstreams(
                &format!("tcp_services.{name}.upstreams"),
                &tcp.upstreams,
                issues,
            );
        }

        for (idx, sni) in tcp.sni.iter().enumerate() {
            if !is_valid_host_pattern(sni) {
                issues.push(ValidationIssue::new(
                    format!("tcp_services.{name}.sni[{idx}]"),
                    format!("invalid SNI pattern '{sni}'"),
                ));
            }
        }
    }
}

/// Returns the path component of an absolute URL string without a URL parser dependency.
fn oidc_url_path(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r)?;
    let path_start = rest.find('/')?;
    let path = rest[path_start..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    Some(path.to_owned())
}

/// Rejects `[REDACTED]` markers on OIDC secrets even when disabled, matching
/// every other `SecretString` field (a marker is never a credential).
pub fn validate_oidc_redacted_secrets(
    oidc: &OidcConfig,
    base_path: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    if oidc.cookie_secret.expose() == REDACTED_SENTINEL {
        issues.push(ValidationIssue::new(
            format!("{base_path}.cookie_secret"),
            "redaction marker is not a credential; supply a new cookie_secret",
        ));
    }
    if oidc
        .client_secret
        .as_ref()
        .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.client_secret"),
            "redaction marker is not a credential; supply a new client_secret",
        ));
    }
}

/// Validates an [`OidcConfig`] under `base_path`, pushing any issues. `is_admin`
/// additionally requires the redirect path to end with `/api/v1/auth/oidc/callback`.
#[expect(clippy::too_many_lines, reason = "declarative OIDC validation rules")]
pub fn validate_oidc_config(
    oidc: &OidcConfig,
    base_path: &str,
    is_admin: bool,
    issues: &mut Vec<ValidationIssue>,
) {
    let url_ok = |url: &str| {
        !url.chars().any(|c| c.is_whitespace() || c.is_control())
            && (url.starts_with("https://")
                || (oidc.allow_insecure_http && url.starts_with("http://")))
            && url.split_once("://").is_some_and(|(_, r)| {
                !r.split(['/', '?', '#'])
                    .next()
                    .unwrap_or_default()
                    .is_empty()
            })
    };
    if !url_ok(&oidc.issuer) {
        issues.push(ValidationIssue::new(
            format!("{base_path}.issuer"),
            if oidc.allow_insecure_http {
                "issuer must be a valid http:// or https:// URL without whitespace"
            } else {
                "issuer must be a valid https:// URL without whitespace (set allow_insecure_http = true to permit http://)"
            },
        ));
    }
    if url_ok(&oidc.redirect_url) {
        let path = oidc_url_path(&oidc.redirect_url).unwrap_or_default();
        if is_admin {
            if !path.ends_with("/api/v1/auth/oidc/callback") {
                issues.push(ValidationIssue::new(
                    format!("{base_path}.redirect_url"),
                    "admin oidc redirect_url path must end with /api/v1/auth/oidc/callback",
                ));
            }
        } else if path.is_empty() || path == "/" {
            issues.push(ValidationIssue::new(
                format!("{base_path}.redirect_url"),
                "route oidc redirect_url path must be non-empty and not '/'",
            ));
        }
    } else {
        issues.push(ValidationIssue::new(
            format!("{base_path}.redirect_url"),
            if oidc.allow_insecure_http {
                "redirect_url must be a valid http:// or https:// URL without whitespace"
            } else {
                "redirect_url must be a valid https:// URL without whitespace (set allow_insecure_http = true to permit http://)"
            },
        ));
    }
    if oidc.client_id.trim().is_empty() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.client_id"),
            "client_id must not be empty",
        ));
    }
    if oidc.cookie_name.is_empty()
        || !oidc
            .cookie_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.cookie_name"),
            "cookie_name must be a valid HTTP cookie token ([A-Za-z0-9._-]+, non-empty)",
        ));
    }
    if oidc.groups_claim.trim().is_empty() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.groups_claim"),
            "groups_claim must not be empty",
        ));
    }
    if oidc.session_ttl.as_duration().is_zero() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.session_ttl"),
            "session_ttl must be > 0",
        ));
    }
    if !oidc.scopes.iter().any(|s| s == "openid") {
        issues.push(ValidationIssue::new(
            format!("{base_path}.scopes"),
            "scopes must contain \"openid\"",
        ));
    }
    if oidc.cookie_secret.expose() == REDACTED_SENTINEL || oidc.cookie_secret.expose().len() < 32 {
        issues.push(ValidationIssue::new(
            format!("{base_path}.cookie_secret"),
            "cookie_secret must be at least 32 bytes and not [REDACTED]",
        ));
    }
    if oidc
        .client_secret
        .as_ref()
        .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.client_secret"),
            "redaction marker is not a credential; supply a new client_secret",
        ));
    }
    for (claim, header) in &oidc.forward_claims_headers {
        if claim.contains(|c: char| c.is_whitespace() || c.is_control())
            || !is_valid_http_header_name(header)
        {
            issues.push(ValidationIssue::new(
                format!("{base_path}.forward_claims_headers"),
                format!("invalid forward_claims_headers entry '{claim}' -> '{header}'"),
            ));
        }
    }
}

/// Validates a [`JwtAuthConfig`] under `base_path`, pushing any issues.
pub fn validate_jwt_auth(jwt: &JwtAuthConfig, base_path: &str, issues: &mut Vec<ValidationIssue>) {
    if jwt.allowed_algorithms.is_empty() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.allowed_algorithms"),
            "allowed_algorithms must not be empty",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for alg in &jwt.allowed_algorithms {
        if !seen.insert(*alg) {
            issues.push(ValidationIssue::new(
                format!("{base_path}.allowed_algorithms"),
                format!("duplicate allowed_algorithms entry '{}'", alg.as_str()),
            ));
        }
    }
    let has_json = jwt
        .jwks_json
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_url = jwt
        .jwks_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_json && !has_url {
        issues.push(ValidationIssue::new(
            base_path.to_owned(),
            "jwt_auth requires either 'jwks_json' or 'jwks_url'",
        ));
    }
    if let Some(json) = jwt.jwks_json.as_deref().filter(|s| !s.trim().is_empty())
        && !serde_json::from_str::<serde_json::Value>(json)
            .ok()
            .and_then(|v| v.get("keys").cloned())
            .is_some_and(|keys| keys.is_array())
    {
        issues.push(ValidationIssue::new(
            format!("{base_path}.jwks_json"),
            "jwks_json must be a JSON object with a 'keys' array",
        ));
    }
    if let Some(url) = jwt.jwks_url.as_deref().filter(|s| !s.trim().is_empty()) {
        if !valid_jwks_url(url, jwt.allow_insecure_http) {
            issues.push(ValidationIssue::new(
                format!("{base_path}.jwks_url"),
                if jwt.allow_insecure_http {
                    "jwks_url must be a valid http:// or https:// URL with a host"
                } else {
                    "jwks_url must be a valid https:// URL with a host (set allow_insecure_http = true to permit http://)"
                },
            ));
        }
        if jwt.jwks_refresh.as_duration().is_zero() {
            issues.push(ValidationIssue::new(
                format!("{base_path}.jwks_refresh"),
                "jwks_refresh must be > 0 when jwks_url is set",
            ));
        }
        if jwt.jwks_min_refresh_interval.as_duration().is_zero() {
            issues.push(ValidationIssue::new(
                format!("{base_path}.jwks_min_refresh_interval"),
                "jwks_min_refresh_interval must be > 0 when jwks_url is set",
            ));
        }
    } else if jwt.jwks_min_refresh_interval.as_duration().is_zero() {
        issues.push(ValidationIssue::new(
            format!("{base_path}.jwks_min_refresh_interval"),
            "jwks_min_refresh_interval must be > 0",
        ));
    }
}

/// Minimal structural JWKS URL check: scheme gate plus a non-empty,
/// whitespace-free authority. The SSRF-safe fetch client re-validates
/// scheme, IP literals, and DNS answers before connecting.
fn valid_jwks_url(url: &str, allow_insecure_http: bool) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let scheme_ok = scheme.eq_ignore_ascii_case("https")
        || (allow_insecure_http && scheme.eq_ignore_ascii_case("http"));
    if !scheme_ok || rest.is_empty() {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && authority
            .chars()
            .all(|c| !c.is_whitespace() && c.is_ascii_graphic())
        && !authority.contains("..")
        && authority
            .rsplit('@')
            .next()
            .is_some_and(|host_port| !host_port.is_empty())
}

fn validate_admin_and_dashboard(
    admin: &AdminConfig,
    dashboard: &DashboardConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    validate_admin_sessions(admin, issues);
    if admin.enabled {
        for (i, token) in admin.bearer_tokens.iter().enumerate() {
            if token.expose().trim().is_empty() {
                issues.push(ValidationIssue::new(
                    format!("admin.bearer_tokens[{i}]"),
                    "supply a non-empty bearer token or remove this entry",
                ));
            }
        }
    }
    if admin.enabled {
        let is_loopback = admin.bind.ip().is_loopback();
        let has_auth = !admin.bearer_tokens.is_empty()
            || admin.jwt.is_some()
            || admin.oidc.as_ref().is_some_and(|o| o.enabled)
            || !admin.users.is_empty()
            || admin.trusted_proxy.as_ref().is_some_and(|p| p.enabled);
        if !is_loopback && !has_auth && !admin.allow_insecure_no_auth {
            issues.push(ValidationIssue::new(
                "admin.bind",
                format!(
                    "refusing non-loopback admin bind '{}' without bearer_tokens, jwt, oidc, users, trusted_proxy, or allow_insecure_no_auth = true",
                    admin.bind
                ),
            ));
        }

        if !admin.metrics_path.starts_with('/') {
            issues.push(ValidationIssue::new(
                "admin.metrics_path",
                "admin metrics_path must start with '/'",
            ));
        }
    }
    if let Some(jwt) = &admin.jwt {
        validate_jwt_auth(jwt, "admin.jwt", issues);
    }
    if let Some(oidc) = &admin.oidc {
        if oidc.enabled {
            validate_oidc_config(oidc, "admin.oidc", true, issues);
        } else {
            validate_oidc_redacted_secrets(oidc, "admin.oidc", issues);
        }
    }

    let base = dashboard.base_path.trim_end_matches('/');
    if !base.starts_with('/')
        || base.is_empty()
        || base == "/api"
        || base.starts_with("/api/")
        || base == "/healthz"
        || base == "/readyz"
        || base == admin.metrics_path.trim_end_matches('/')
        || base
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '?' | '#'))
        || !normalize_http_path_strict(base).is_ok_and(|normalized| normalized == base)
    {
        issues.push(ValidationIssue::new(
            "dashboard.base_path",
            "dashboard base_path must be a canonical non-root path outside reserved admin routes, even when disabled",
        ));
    }
}

fn validate_admin_sessions(admin: &AdminConfig, issues: &mut Vec<ValidationIssue>) {
    let mut names = std::collections::HashSet::new();
    for (index, user) in admin.users.iter().enumerate() {
        if user.username.is_empty()
            || user.username.len() > 128
            || !user
                .username
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b':')
            || !names.insert(user.username.to_ascii_lowercase())
        {
            issues.push(ValidationIssue::new(format!("admin.users[{index}].username"), "username must be unique (case-insensitive), 1..=128 printable ASCII characters without whitespace or ':'"));
        }
        if !is_argon2id_phc(user.password_hash.expose()) {
            issues.push(ValidationIssue::new(format!("admin.users[{index}].password_hash"), "expected an Argon2id PHC hash, not plaintext or [REDACTED]; use vaelway auth hash-password / vaelway auth set-user"));
        }
    }
    if admin
        .session_secret
        .as_ref()
        .is_some_and(|s| s.expose().len() < 16 || s.expose() == REDACTED_SENTINEL)
    {
        issues.push(ValidationIssue::new(
            "admin.session_secret",
            "session secret must be at least 16 bytes and not [REDACTED]",
        ));
    }
    if !(std::time::Duration::from_mins(1)..=std::time::Duration::from_hours(30 * 24))
        .contains(&admin.session_ttl.as_duration())
    {
        issues.push(ValidationIssue::new(
            "admin.session_ttl",
            "session TTL must be between 60s and 30d",
        ));
    }
    if let Some(proxy) = &admin.trusted_proxy
        && !proxy.enabled
        && proxy
            .shared_secret
            .as_ref()
            .is_some_and(|s| s.expose() == REDACTED_SENTINEL)
    {
        issues.push(ValidationIssue::new(
            "admin.trusted_proxy.shared_secret",
            "shared_secret must not be [REDACTED]",
        ));
    }
    if let Some(proxy) = &admin.trusted_proxy
        && proxy.enabled
    {
        if proxy.trusted_cidrs.is_empty() && proxy.trusted_lists.is_empty() {
            issues.push(ValidationIssue::new(
                "admin.trusted_proxy",
                "at least one of trusted_cidrs or trusted_lists is required",
            ));
        }
        if proxy.trusted_cidrs.iter().any(|net| is_catch_all_net(*net)) {
            issues.push(ValidationIssue::new(
                "admin.trusted_proxy.trusted_cidrs",
                "catch-all trusted networks (/0) are forbidden",
            ));
        }
        for (field, name) in [
            ("user_header", Some(&proxy.user_header)),
            ("groups_header", proxy.groups_header.as_ref()),
            ("shared_secret_header", proxy.shared_secret_header.as_ref()),
        ] {
            if name.is_some_and(|s| http::header::HeaderName::from_bytes(s.as_bytes()).is_err()) {
                issues.push(ValidationIssue::new(
                    format!("admin.trusted_proxy.{field}"),
                    "expected a non-empty HTTP header name",
                ));
            }
        }
        if proxy.shared_secret_header.is_some() != proxy.shared_secret.is_some()
            || proxy
                .shared_secret
                .as_ref()
                .is_some_and(|s| s.expose().is_empty() || s.expose() == REDACTED_SENTINEL)
        {
            issues.push(ValidationIssue::new(
                "admin.trusted_proxy.shared_secret",
                "pair a non-empty, non-redacted secret with shared_secret_header",
            ));
        }
        if !proxy.required_groups.is_empty() && proxy.groups_header.is_none() {
            issues.push(ValidationIssue::new(
                "admin.trusted_proxy.groups_header",
                "required_groups requires groups_header",
            ));
        }
    }
}

fn validate_tls_and_acme(tls: &TlsConfig, acme: &AcmeConfig, issues: &mut Vec<ValidationIssue>) {
    if tls.require_client_cert && tls.client_ca_pem.is_none() {
        issues.push(ValidationIssue::new(
            "tls.client_ca_pem",
            "require_client_cert = true requires 'client_ca_pem' to be set",
        ));
    }

    if acme.enabled {
        if !(acme.directory_url.starts_with("https://")
            || acme.directory_url.starts_with("http://"))
        {
            issues.push(ValidationIssue::new(
                "acme.directory_url",
                "acme directory_url must start with 'https://' or 'http://'",
            ));
        }

        match &acme.email {
            Some(email) if !email.trim().is_empty() && email.contains('@') => {}
            _ => issues.push(ValidationIssue::new(
                "acme.email",
                "acme requires a valid contact email when enabled",
            )),
        }

        if !acme.agree_tos {
            issues.push(ValidationIssue::new(
                "acme.agree_tos",
                "acme.agree_tos must be true when ACME is enabled",
            ));
        }

        if acme.renew_before_days == 0 {
            issues.push(ValidationIssue::new(
                "acme.renew_before_days",
                "acme.renew_before_days must be >= 1",
            ));
        }

        if acme.check_interval.0.is_zero() {
            issues.push(ValidationIssue::new(
                "acme.check_interval",
                "acme.check_interval must be > 0",
            ));
        }
    }

    validate_on_demand(tls, acme, issues);
}

fn validate_on_demand(tls: &TlsConfig, acme: &AcmeConfig, issues: &mut Vec<ValidationIssue>) {
    if let Some(od) = &acme.on_demand
        && od.enabled
    {
        if !(acme.enabled || tls.dev_ca.enabled) {
            issues.push(ValidationIssue::new(
                "acme.on_demand",
                "on-demand TLS requires acme.enabled or tls.dev_ca.enabled",
            ));
        }
        let has_ask = od.ask_url.as_ref().is_some_and(|u| !u.trim().is_empty());
        if !has_ask && od.allowed_domain_suffixes.is_empty() {
            issues.push(ValidationIssue::new(
                "acme.on_demand",
                "on-demand TLS requires ask_url or non-empty allowed_domain_suffixes (unbounded issuance is not allowed)",
            ));
        }
        if let Some(url) = &od.ask_url {
            let uri_ok = !url.trim().is_empty()
                && !url.chars().any(|c| c.is_whitespace() || c.is_control())
                && url.parse::<http::Uri>().is_ok_and(|uri| {
                    let scheme_ok = match uri.scheme_str() {
                        Some("https") => true,
                        Some("http") => od.allow_insecure_http,
                        _ => false,
                    };
                    scheme_ok && uri.authority().is_some()
                });
            if !uri_ok {
                issues.push(ValidationIssue::new(
                    "acme.on_demand.ask_url",
                    if od.allow_insecure_http {
                        "requires an absolute http:// or https:// URL without whitespace"
                    } else {
                        "requires an absolute https:// URL without whitespace (set allow_insecure_http = true to allow http://)"
                    },
                ));
            }
        }
        for (idx, suffix) in od.allowed_domain_suffixes.iter().enumerate() {
            if !is_valid_on_demand_suffix(suffix) {
                issues.push(ValidationIssue::new(
                    format!("acme.on_demand.allowed_domain_suffixes[{idx}]"),
                    "must be a hostname or leading-dot suffix using only [A-Za-z0-9.-], no '*', '..', whitespace or empty labels",
                ));
            }
        }
        for (field, value) in [
            ("ask_timeout", od.ask_timeout.0),
            ("issuance_timeout", od.issuance_timeout.0),
            ("negative_cache_ttl", od.negative_cache_ttl.0),
        ] {
            if value.is_zero() {
                issues.push(ValidationIssue::new(
                    format!("acme.on_demand.{field}"),
                    format!("{field} must be > 0"),
                ));
            }
        }
        if od.max_certificates == 0 {
            issues.push(ValidationIssue::new(
                "acme.on_demand.max_certificates",
                "max_certificates must be > 0",
            ));
        }
        if od.max_concurrent_issuances == 0 {
            issues.push(ValidationIssue::new(
                "acme.on_demand.max_concurrent_issuances",
                "max_concurrent_issuances must be > 0",
            ));
        }
        if od.rate_limit_per_minute == 0 {
            issues.push(ValidationIssue::new(
                "acme.on_demand.rate_limit_per_minute",
                "rate_limit_per_minute must be > 0",
            ));
        }
    }
}

/// Checks an on-demand allowed-domain entry: exact hostname or leading-dot
/// suffix over `[A-Za-z0-9.-]`, no `*`, `..`, whitespace/NUL/control, empty
/// labels, or labels starting/ending with `-`.
#[must_use]
pub fn is_valid_on_demand_suffix(entry: &str) -> bool {
    if entry.is_empty()
        || entry.len() > 253
        || entry.contains("..")
        || entry
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    {
        return false;
    }
    let body = entry.strip_prefix('.').unwrap_or(entry);
    if body.is_empty() || body.starts_with('.') || body.ends_with('.') || body.ends_with('-') {
        return false;
    }
    body.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

/// Checks whether `name` is a valid, path-safe IP list identifier (`[A-Za-z0-9._-]+`, 1..=64 chars, no `..`).
pub fn is_valid_ip_list_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_ip_lists(ip_lists: &BTreeMap<String, IpListConfig>, issues: &mut Vec<ValidationIssue>) {
    for (name, cfg) in ip_lists {
        if !is_valid_ip_list_name(name) {
            issues.push(ValidationIssue::new(
                format!("ip_lists.{name}"),
                "ip_list name must be 1..=64 chars matching [A-Za-z0-9._-]+ without '..' or path separators",
            ));
        }
        match cfg {
            IpListConfig::Inline {
                cidrs,
                allow_catch_all,
            } => {
                if !allow_catch_all
                    && (cidrs.iter().any(|net| is_catch_all_net(*net))
                        || CompiledIpList::new(cidrs).is_catch_all())
                {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.cidrs"),
                        "catch-all /0 CIDR requires allow_catch_all = true",
                    ));
                }
            }
            IpListConfig::File {
                path,
                poll_interval,
                max_entries,
                min_entries,
                ..
            } => {
                if path.as_os_str().is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.path"),
                        "file path cannot be empty",
                    ));
                }
                if poll_interval.0.is_zero() {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.poll_interval"),
                        "poll_interval must be > 0",
                    ));
                }
                if *max_entries == 0 {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.max_entries"),
                        "max_entries must be > 0",
                    ));
                }
                if *min_entries > *max_entries {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.min_entries"),
                        "min_entries cannot exceed max_entries",
                    ));
                }
            }
            IpListConfig::Http { .. } => {
                validate_http_ip_list(name, cfg, issues);
            }
            IpListConfig::Api {
                max_entries,
                default_ttl,
                ..
            } => {
                if *max_entries == 0 {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.max_entries"),
                        "max_entries must be > 0",
                    ));
                }
                if default_ttl.is_some_and(|ttl| ttl.0.is_zero()) {
                    issues.push(ValidationIssue::new(
                        format!("ip_lists.{name}.default_ttl"),
                        "default_ttl must be > 0",
                    ));
                }
            }
        }
    }
}

fn validate_http_ip_list(name: &str, cfg: &IpListConfig, issues: &mut Vec<ValidationIssue>) {
    let IpListConfig::Http {
        url,
        interval,
        timeout,
        headers,
        allow_insecure_http,
        max_bytes,
        max_entries,
        min_entries,
        ..
    } = cfg
    else {
        return;
    };

    let uri_ok = url.parse::<http::Uri>().is_ok_and(|uri| {
        let scheme_ok = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => *allow_insecure_http,
            _ => false,
        };
        scheme_ok && uri.authority().is_some()
    });
    if !uri_ok {
        issues.push(ValidationIssue::new(
            format!("ip_lists.{name}.url"),
            if *allow_insecure_http {
                "requires an absolute http:// or https:// URL"
            } else {
                "requires an absolute https:// URL (set allow_insecure_http = true to allow http://)"
            },
        ));
    }
    if interval.0.is_zero() {
        issues.push(ValidationIssue::new(
            format!("ip_lists.{name}.interval"),
            "interval must be > 0",
        ));
    }
    if timeout.0.is_zero() {
        issues.push(ValidationIssue::new(
            format!("ip_lists.{name}.timeout"),
            "timeout must be > 0",
        ));
    }
    if max_bytes.as_u64() == 0 {
        issues.push(ValidationIssue::new(
            format!("ip_lists.{name}.max_bytes"),
            "max_bytes must be > 0",
        ));
    }
    if *max_entries == 0 {
        issues.push(ValidationIssue::new(
            format!("ip_lists.{name}.max_entries"),
            "max_entries must be > 0",
        ));
    }
    if *min_entries > *max_entries {
        issues.push(ValidationIssue::new(
            format!("ip_lists.{name}.min_entries"),
            "min_entries cannot exceed max_entries",
        ));
    }
    for (hdr_name, secret) in headers {
        if http::HeaderName::from_bytes(hdr_name.as_bytes()).is_err()
            || (secret.expose() != REDACTED_SENTINEL
                && http::HeaderValue::from_str(secret.expose()).is_err())
        {
            issues.push(ValidationIssue::new(
                format!("ip_lists.{name}.headers.{hdr_name}"),
                "invalid HTTP header name or value",
            ));
        }
    }
}

fn check_list_refs(
    list_names: &[String],
    ip_lists: &BTreeMap<String, IpListConfig>,
    path: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    for (idx, list_name) in list_names.iter().enumerate() {
        if !ip_lists.contains_key(list_name) {
            issues.push(ValidationIssue::new(
                format!("{path}[{idx}]"),
                format!("referenced ip_list '{list_name}' is not defined"),
            ));
        }
    }
}

fn check_filter_list_refs(
    filter: Option<&IpFilterConfig>,
    ip_lists: &BTreeMap<String, IpListConfig>,
    base_path: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(filter) = filter {
        check_list_refs(
            &filter.allow_lists,
            ip_lists,
            &format!("{base_path}.allow_lists"),
            issues,
        );
        check_list_refs(
            &filter.deny_lists,
            ip_lists,
            &format!("{base_path}.deny_lists"),
            issues,
        );
    }
}

fn validate_ip_list_references(cfg: &VaelwayConfig, issues: &mut Vec<ValidationIssue>) {
    for (listener_name, listener) in &cfg.listeners {
        if listener.proxy_protocol.enabled {
            check_list_refs(
                &listener.proxy_protocol.trusted_lists,
                &cfg.ip_lists,
                &format!("listeners.{listener_name}.proxy_protocol.trusted_lists"),
                issues,
            );
        }
    }
    check_list_refs(
        &cfg.security.trusted_proxies_lists,
        &cfg.ip_lists,
        "security.trusted_proxies_lists",
        issues,
    );
    check_filter_list_refs(
        cfg.security.ip_filter.as_ref(),
        &cfg.ip_lists,
        "security.ip_filter",
        issues,
    );
    for (route_name, route) in &cfg.routes {
        check_filter_list_refs(
            route.ip_filter.as_ref(),
            &cfg.ip_lists,
            &format!("routes.{route_name}.ip_filter"),
            issues,
        );
    }
    for (tcp_name, tcp) in &cfg.tcp_services {
        check_filter_list_refs(
            tcp.ip_filter.as_ref(),
            &cfg.ip_lists,
            &format!("tcp_services.{tcp_name}.ip_filter"),
            issues,
        );
    }
    check_filter_list_refs(
        cfg.admin.ip_filter.as_ref(),
        &cfg.ip_lists,
        "admin.ip_filter",
        issues,
    );
    if let Some(proxy) = &cfg.admin.trusted_proxy {
        check_list_refs(
            &proxy.trusted_lists,
            &cfg.ip_lists,
            "admin.trusted_proxy.trusted_lists",
            issues,
        );
    }
}

fn validate_observability(obs: &ObservabilityConfig, issues: &mut Vec<ValidationIssue>) {
    if !obs.otel.sample_rate.is_finite() || !(0.0..=1.0).contains(&obs.otel.sample_rate) {
        issues.push(ValidationIssue::new(
            "observability.otel.sample_rate",
            "otel sample_rate must be finite and in [0.0, 1.0]",
        ));
    }
    if obs.otel.enabled
        && obs
            .otel
            .endpoint
            .as_deref()
            .is_none_or(|e| e.trim().is_empty())
    {
        issues.push(ValidationIssue::new(
            "observability.otel.endpoint",
            "otel endpoint is required when otel is enabled",
        ));
    }
}

fn is_valid_host_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.len() != pattern.len() {
        return false;
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return false;
    }
    if trimmed == "*" {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        return !rest.is_empty() && !rest.contains('*') && !rest.starts_with('.');
    }
    !trimmed.contains('*')
}

fn is_valid_route_path(pattern: &str) -> bool {
    if pattern.is_empty()
        || !pattern.starts_with('/')
        || pattern.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }

    let mut depth = 0_i32;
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
