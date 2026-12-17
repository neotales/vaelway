//! SSRF-safe, bounded outbound HTTP/HTTPS client backed by `rustls` + `ring`.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderName, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH};
use reqwest::redirect::Policy;
use vaelway_core::VaelwayError;
use vaelway_core::config::UpstreamTlsConfig;
use vaelway_core::types::SecretString;

use crate::resolver::build_upstream_tls_config;

/// Security and resource bounds enforced by [`SafeOutboundClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundPolicy {
    /// Permit cleartext `http://` URLs (default `false`: `https://` only).
    pub allow_insecure_http: bool,
    /// Permit loopback, RFC1918, IPv6 ULA, and CGNAT destinations (default `false`).
    pub allow_private_ips: bool,
    /// Permit link-local metadata ranges (`169.254.0.0/16`, `fe80::/10`; default `false`).
    pub allow_link_local: bool,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Total request timeout.
    pub request_timeout: Duration,
    /// Maximum response body size in bytes.
    pub max_response_bytes: u64,
    /// Optional custom CA PEM bundle file trusted in addition to webpki/native roots.
    pub custom_ca_pem: Option<std::path::PathBuf>,
}

impl Default for OutboundPolicy {
    fn default() -> Self {
        Self {
            allow_insecure_http: false,
            allow_private_ips: false,
            allow_link_local: false,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            max_response_bytes: 8 * 1024 * 1024,
            custom_ca_pem: None,
        }
    }
}

/// Conditional bounded GET response from [`SafeOutboundClient::get_bounded`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundedFetchResponse {
    /// Server returned `2xx` with a body within `max_response_bytes`.
    Modified {
        /// HTTP status code returned by the server (a 2xx other than 304).
        status: u16,
        /// Response body bytes.
        body: Vec<u8>,
        /// Optional `ETag` response header.
        etag: Option<String>,
        /// Optional `Last-Modified` response header.
        last_modified: Option<String>,
    },
    /// Server returned `304 Not Modified`.
    NotModified {
        /// Optional `ETag` response header.
        etag: Option<String>,
        /// Optional `Last-Modified` response header.
        last_modified: Option<String>,
    },
}

/// DNS-pinning resolver that validates every resolved address against [`OutboundPolicy`]
/// before any TCP connection is established.
#[derive(Clone, Debug)]
struct SsrfSafeResolver {
    policy: OutboundPolicy,
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy.clone();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?
                .collect();

            if resolved.is_empty() {
                return Err("DNS resolution returned no addresses".into());
            }

            for addr in &resolved {
                validate_outbound_ip(&policy, addr.ip())
                    .map_err(|msg| -> Box<dyn std::error::Error + Send + Sync> { msg.into() })?;
            }

            let iter: Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

/// Validates a destination IP address (canonicalizing IPv4-mapped IPv6 first) against `policy`.
///
/// # Errors
///
/// Returns `Err` when `ip` is blocked by `policy` (unspecified, multicast, private/link-local/metadata ranges unless allowed).
pub fn validate_outbound_ip(policy: &OutboundPolicy, ip: IpAddr) -> Result<(), String> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.octets()[0] == 0 {
                return Err(format!("blocked unspecified IPv4 destination {v4}"));
            }
            if v4.is_multicast() {
                return Err(format!("blocked multicast IPv4 destination {v4}"));
            }
            if v4.is_broadcast() {
                return Err(format!("blocked broadcast IPv4 destination {v4}"));
            }
            if v4.is_link_local() && !policy.allow_link_local {
                return Err(format!("blocked link-local IPv4 destination {v4}"));
            }
            let octets = v4.octets();
            if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                return Err(format!("blocked benchmarking IPv4 destination {v4}"));
            }
            if octets[0] >= 240 {
                return Err(format!("blocked reserved IPv4 destination {v4}"));
            }
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            if (v4.is_loopback() || v4.is_private() || is_cgnat) && !policy.allow_private_ips {
                return Err(format!(
                    "blocked private/loopback/CGNAT IPv4 destination {v4}"
                ));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Err(format!("blocked unspecified IPv6 destination {v6}"));
            }
            if v6.is_multicast() {
                return Err(format!("blocked multicast IPv6 destination {v6}"));
            }
            if v6.is_unicast_link_local() && !policy.allow_link_local {
                return Err(format!("blocked link-local IPv6 destination {v6}"));
            }
            if (v6.is_loopback() || v6.is_unique_local()) && !policy.allow_private_ips {
                return Err(format!("blocked loopback/ULA IPv6 destination {v6}"));
            }
            // ::1 was handled above (loopback allowed when allow_private_ips).
            let segs = v6.segments();
            let val = u128::from(v6);
            if !v6.is_loopback() && val < (1_u128 << 32) {
                return Err(format!("blocked IPv4-compatible IPv6 destination {v6}"));
            }
            if segs[0] & 0xffc0 == 0xfec0 {
                return Err(format!("blocked site-local IPv6 destination {v6}"));
            }
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6].iter().all(|s| *s == 0) {
                return Err(format!("blocked NAT64 well-known IPv6 destination {v6}"));
            }
            if segs[0] == 0x2002 {
                return Err(format!("blocked 6to4 IPv6 destination {v6}"));
            }
            if segs[0] == 0x2001 && segs[1] == 0 {
                return Err(format!("blocked Teredo IPv6 destination {v6}"));
            }
            Ok(())
        }
    }
}

/// SSRF-hardened, redirect-disabled, size-bounded outbound HTTP/HTTPS client.
#[derive(Clone, Debug)]
pub struct SafeOutboundClient {
    client: reqwest::Client,
    policy: OutboundPolicy,
}

/// Cached default TLS config so builds do not re-parse native roots
/// (`/etc/ssl/certs`) on every JWKS/discovery/token call.
static DEFAULT_TLS_CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

impl SafeOutboundClient {
    /// Builds a [`SafeOutboundClient`] enforcing `policy` with `rustls` + `ring`,
    /// `Policy::none()` redirects, `no_proxy()`, and [`SsrfSafeResolver`].
    #[allow(deprecated)]
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Tls`] when the TLS configuration cannot be built (e.g. an unreadable/invalid `custom_ca_pem`).
    pub fn build(policy: OutboundPolicy) -> Result<Self, VaelwayError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_cfg = if policy.custom_ca_pem.is_none() {
            DEFAULT_TLS_CONFIG
                .get_or_init(|| {
                    build_upstream_tls_config(&UpstreamTlsConfig::default())
                        .map_err(|e| e.to_string())
                })
                .as_ref()
                .map_err(|msg| VaelwayError::Tls(msg.clone()))?
                .clone()
        } else {
            let upstream_tls = UpstreamTlsConfig {
                ca_pem: policy.custom_ca_pem.clone(),
                ..UpstreamTlsConfig::default()
            };
            build_upstream_tls_config(&upstream_tls)?
        };

        let client = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls_cfg).clone())
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(policy.connect_timeout)
            .timeout(policy.request_timeout)
            .dns_resolver(Arc::new(SsrfSafeResolver {
                policy: policy.clone(),
            }))
            .build()
            .map_err(|err| VaelwayError::Tls(format!("failed to build outbound client: {err}")))?;

        Ok(Self { client, policy })
    }

    /// Returns the active [`OutboundPolicy`].
    pub fn policy(&self) -> &OutboundPolicy {
        &self.policy
    }

    /// Validates scheme (`https://`, or `http://` when allowed) and any IP-literal
    /// host against the SSRF policy before connecting.
    fn validate_url(&self, url: &str) -> Result<reqwest::Url, VaelwayError> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|err| VaelwayError::Config(format!("invalid outbound URL: {err}")))?;
        match parsed.scheme() {
            "https" => {}
            "http" if self.policy.allow_insecure_http => {}
            "http" => {
                return Err(VaelwayError::Config(
                    "cleartext http:// URL rejected (allow_insecure_http = false)".to_owned(),
                ));
            }
            other => {
                return Err(VaelwayError::Config(format!(
                    "unsupported outbound URL scheme '{other}'"
                )));
            }
        }
        // hyper-util bypasses custom Resolve for IP literals, so validate IP literals up front.
        let host = parsed
            .host_str()
            .ok_or_else(|| VaelwayError::Config("outbound URL is missing a host".to_owned()))?;
        let bare_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
            validate_outbound_ip(&self.policy, ip).map_err(VaelwayError::Config)?;
        }
        Ok(parsed)
    }

    async fn read_bounded(&self, mut response: reqwest::Response) -> Result<Vec<u8>, VaelwayError> {
        let max_bytes = self.policy.max_response_bytes;
        if let Some(content_len) = response.content_length()
            && content_len > max_bytes
        {
            return Err(VaelwayError::Config(format!(
                "outbound response Content-Length ({content_len} bytes) exceeds limit ({max_bytes} bytes)"
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            VaelwayError::Runtime(format!(
                "failed reading outbound response body: {}",
                err.without_url()
            ))
        })? {
            let next_len = body.len().checked_add(chunk.len()).ok_or_else(|| {
                VaelwayError::Config("outbound response body exceeds addressable memory".to_owned())
            })?;
            if u64::try_from(next_len).unwrap_or(u64::MAX) > max_bytes {
                return Err(VaelwayError::Config(format!(
                    "outbound response body exceeds max_response_bytes ({max_bytes})"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn apply_headers(
        request: reqwest::RequestBuilder,
        headers: &BTreeMap<String, SecretString>,
    ) -> Result<reqwest::RequestBuilder, VaelwayError> {
        let mut req = request;
        for (name, secret) in headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                VaelwayError::Config(format!("invalid outbound header name '{name}'"))
            })?;
            let header_value = HeaderValue::from_str(secret.expose()).map_err(|_| {
                VaelwayError::Config(format!("invalid header value for outbound header '{name}'"))
            })?;
            req = req.header(header_name, header_value);
        }
        Ok(req)
    }

    /// `POST`s a JSON body to `url` under the same scheme/SSRF/redirect/size
    /// policy as [`Self::get_bounded`], returning the bounded response body on
    /// `2xx`. Request/response bodies and header values never appear in errors.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Proxy`] when the URL violates `policy`, the request fails, or the response exceeds the byte cap; error messages never contain secret headers or response bodies.
    pub async fn post_json_bounded(
        &self,
        url: &str,
        headers: &BTreeMap<String, SecretString>,
        json_body: &[u8],
    ) -> Result<Vec<u8>, VaelwayError> {
        let parsed = self.validate_url(url)?;
        let request = Self::apply_headers(self.client.post(parsed), headers)?
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(json_body.to_vec());
        let response = request
            .send()
            .await
            .map_err(|_| VaelwayError::Runtime("outbound HTTP request failed".to_owned()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(VaelwayError::Runtime(format!(
                "outbound HTTP request returned status {status}"
            )));
        }
        self.read_bounded(response).await
    }

    /// `POST`s an `application/x-www-form-urlencoded` body to `url` under the same
    /// scheme/SSRF/redirect/size policy as [`Self::get_bounded`], returning the
    /// bounded response body on `2xx`. Form values and header secrets never
    /// appear in errors.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Proxy`] when the URL violates `policy`, the request fails, or the response exceeds the byte cap; error messages never contain secret form values or response bodies.
    pub async fn post_form_bounded(
        &self,
        url: &str,
        headers: &BTreeMap<String, SecretString>,
        form: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, VaelwayError> {
        fn encode_component(value: &str) -> String {
            let mut out = String::with_capacity(value.len());
            for byte in value.bytes() {
                match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        out.push(byte as char);
                    }
                    b' ' => out.push('+'),
                    other => {
                        use std::fmt::Write as _;
                        let _ = write!(out, "%{other:02X}");
                    }
                }
            }
            out
        }
        let parsed = self.validate_url(url)?;
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", encode_component(k), encode_component(v)))
            .collect::<Vec<_>>()
            .join("&");
        let request = Self::apply_headers(self.client.post(parsed), headers)?
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body);
        let response = request
            .send()
            .await
            .map_err(|_| VaelwayError::Runtime("outbound HTTP request failed".to_owned()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(VaelwayError::Runtime(format!(
                "outbound HTTP request returned status {status}"
            )));
        }
        self.read_bounded(response).await
    }

    /// Performs a conditional `GET` to `url`, validating scheme and IP targets before connecting
    /// and streaming at most `policy.max_response_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Proxy`] when the URL violates `policy`, the request fails, or the response exceeds the byte cap.
    pub async fn get_bounded(
        &self,
        url: &str,
        headers: &BTreeMap<String, SecretString>,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> Result<BoundedFetchResponse, VaelwayError> {
        let parsed = self.validate_url(url)?;
        let mut req = Self::apply_headers(self.client.get(parsed), headers)?;

        if let Some(etag) = etag {
            req = req.header(IF_NONE_MATCH, etag);
        }
        if let Some(last_modified) = last_modified {
            req = req.header(IF_MODIFIED_SINCE, last_modified);
        }

        let response = req.send().await.map_err(|err| {
            VaelwayError::Runtime(format!(
                "outbound HTTP request failed: {}",
                err.without_url()
            ))
        })?;

        let resp_etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let resp_last_modified = response
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let status = response.status();
        if status == StatusCode::NOT_MODIFIED {
            return Ok(BoundedFetchResponse::NotModified {
                etag: resp_etag,
                last_modified: resp_last_modified,
            });
        }
        if !status.is_success() {
            return Err(VaelwayError::Runtime(format!(
                "outbound HTTP request returned status {status}"
            )));
        }

        let body = self.read_bounded(response).await?;

        Ok(BoundedFetchResponse::Modified {
            status: status.as_u16(),
            body,
            etag: resp_etag,
            last_modified: resp_last_modified,
        })
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode as AxumStatus};
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::get;
    use tokio::net::TcpListener;

    use super::*;

    // Wire-size contract: limits exceeding a 32-bit address space must not truncate.
    #[test]
    fn response_limit_retains_u64_wire_size() {
        let limit = u64::from(u32::MAX) + 1;
        let policy = OutboundPolicy {
            max_response_bytes: limit,
            ..OutboundPolicy::default()
        };
        assert_eq!(policy.max_response_bytes, limit);
    }

    async fn spawn_test_server(app: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }

    #[test]
    fn ssrf_ip_validation_blocks_metadata_private_and_mapped_addresses() {
        let strict = OutboundPolicy::default();
        for blocked in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fe80::1",
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fc00::1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "ff02::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                validate_outbound_ip(&strict, ip).is_err(),
                "{blocked} must be blocked under default policy"
            );
        }

        for blocked in [
            "fec0::1",
            "::2",
            "::192.0.2.1",
            "64:ff9b::192.0.2.1",
            "2002::1",
            "2001::1",
            "198.18.0.1",
            "198.19.255.1",
            "240.0.0.1",
            "255.255.255.254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                validate_outbound_ip(&strict, ip).is_err(),
                "{blocked} must be blocked"
            );
            // New ranges stay blocked even when private IPs are allowed.
            let private_ok = OutboundPolicy {
                allow_private_ips: true,
                allow_link_local: true,
                ..OutboundPolicy::default()
            };
            assert!(
                validate_outbound_ip(&private_ok, ip).is_err(),
                "{blocked} must stay blocked with allow_private_ips"
            );
        }
        // ::1 still passes when loopback/private is allowed.
        let private_ok = OutboundPolicy {
            allow_private_ips: true,
            ..OutboundPolicy::default()
        };
        assert!(validate_outbound_ip(&private_ok, "::1".parse().unwrap()).is_ok());

        // Public IPs pass
        assert!(validate_outbound_ip(&strict, "93.184.216.34".parse().unwrap()).is_ok());
        assert!(validate_outbound_ip(&strict, "2001:db8::1".parse().unwrap()).is_ok());

        // allow_private_ips permits private/loopback, still blocks link-local metadata
        let private_ok = OutboundPolicy {
            allow_private_ips: true,
            ..OutboundPolicy::default()
        };
        assert!(validate_outbound_ip(&private_ok, "127.0.0.1".parse().unwrap()).is_ok());
        assert!(validate_outbound_ip(&private_ok, "10.0.0.1".parse().unwrap()).is_ok());
        assert!(validate_outbound_ip(&private_ok, "169.254.169.254".parse().unwrap()).is_err());
        assert!(
            validate_outbound_ip(&private_ok, "::ffff:169.254.169.254".parse().unwrap()).is_err()
        );
    }

    #[tokio::test]
    async fn rejects_insecure_http_and_ssrf_urls_before_connect() {
        let strict_client = SafeOutboundClient::build(OutboundPolicy::default()).unwrap();

        let err = strict_client
            .get_bounded("http://example.com/list.txt", &BTreeMap::new(), None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("allow_insecure_http"));

        let err = strict_client
            .get_bounded("file:///etc/passwd", &BTreeMap::new(), None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("scheme"));

        let http_public_client = SafeOutboundClient::build(OutboundPolicy {
            allow_insecure_http: true,
            ..OutboundPolicy::default()
        })
        .unwrap();

        for target in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://127.0.0.1:1/test",
            "http://10.0.0.1/test",
        ] {
            let err = http_public_client
                .get_bounded(target, &BTreeMap::new(), None, None)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("blocked"),
                "expected SSRF block for {target}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn handles_200_etag_304_and_no_redirects() {
        let app = Router::new()
            .route(
                "/feed",
                get(|headers: HeaderMap| async move {
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("\"v1\"")
                    {
                        return (
                            AxumStatus::NOT_MODIFIED,
                            [(axum::http::header::ETAG, "\"v1\"")],
                            "",
                        )
                            .into_response();
                    }
                    (
                        AxumStatus::OK,
                        [
                            (axum::http::header::ETAG, "\"v1\""),
                            (
                                axum::http::header::LAST_MODIFIED,
                                "Wed, 21 Oct 2015 07:28:00 GMT",
                            ),
                        ],
                        "192.0.2.0/24\n",
                    )
                        .into_response()
                }),
            )
            .route("/redirect", get(|| async { Redirect::temporary("/feed") }));

        let addr = spawn_test_server(app).await;
        let client = SafeOutboundClient::build(OutboundPolicy {
            allow_insecure_http: true,
            allow_private_ips: true,
            max_response_bytes: 32,
            ..OutboundPolicy::default()
        })
        .unwrap();

        let res = client
            .get_bounded(&format!("http://{addr}/feed"), &BTreeMap::new(), None, None)
            .await
            .unwrap();
        assert_eq!(
            res,
            BoundedFetchResponse::Modified {
                status: 200,
                body: b"192.0.2.0/24\n".to_vec(),
                etag: Some("\"v1\"".to_owned()),
                last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_owned()),
            }
        );

        let res = client
            .get_bounded(
                &format!("http://{addr}/feed"),
                &BTreeMap::new(),
                Some("\"v1\""),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            res,
            BoundedFetchResponse::NotModified {
                etag: Some("\"v1\"".to_owned()),
                last_modified: None,
            }
        );

        let err = client
            .get_bounded(
                &format!("http://{addr}/redirect"),
                &BTreeMap::new(),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("307"));
    }

    #[tokio::test]
    async fn fetch_failure_does_not_leak_url_userinfo_or_query() {
        let client = SafeOutboundClient::build(OutboundPolicy {
            allow_insecure_http: true,
            allow_private_ips: true,
            connect_timeout: Duration::from_millis(200),
            request_timeout: Duration::from_millis(500),
            ..OutboundPolicy::default()
        })
        .unwrap();
        let err = client
            .get_bounded(
                "http://user:pass@127.0.0.1:1/list?token=supersecret",
                &BTreeMap::new(),
                None,
                None,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("supersecret"), "{err}");
        assert!(!err.contains("pass"), "{err}");
        assert!(!err.contains("user"), "{err}");
    }

    #[tokio::test]
    async fn enforces_bounded_body_cap_on_content_length_and_chunked() {
        let app = Router::new().route("/large-cl", get(|| async { "a".repeat(64) }));
        let addr = spawn_test_server(app).await;
        let client = SafeOutboundClient::build(OutboundPolicy {
            allow_insecure_http: true,
            allow_private_ips: true,
            max_response_bytes: 32,
            ..OutboundPolicy::default()
        })
        .unwrap();

        let err = client
            .get_bounded(
                &format!("http://{addr}/large-cl"),
                &BTreeMap::new(),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Content-Length"));

        let chunked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chunked_addr = chunked_listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            if let Ok((mut sock, _)) = chunked_listener.accept().await {
                let mut req_buf = [0_u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let payload = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "Connection: close\r\n\r\n",
                    "14\r\naaaaaaaaaaaaaaaaaaaa\r\n",
                    "14\r\nbbbbbbbbbbbbbbbbbbbb\r\n",
                    "0\r\n\r\n",
                );
                let _ = sock.write_all(payload.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let err = client
            .get_bounded(
                &format!("http://{chunked_addr}/large-chunked"),
                &BTreeMap::new(),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("max_response_bytes"));
    }
}
