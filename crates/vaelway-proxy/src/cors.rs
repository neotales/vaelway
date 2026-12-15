//! Route-level CORS preflight short-circuiting and response header injection.

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use vaelway_core::config::{CorsConfig, parse_cors_origin};

static AC_REQ_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-request-private-network");
static AC_ALLOW_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-allow-private-network");

/// Result of matching a request `Origin` against a route's [`CorsConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchedOrigin<'a> {
    /// Matched `"*"` on a non-credentialed policy.
    Wildcard,
    /// Matched an explicit origin or wildcard subdomain pattern.
    Exact(&'a str),
}

impl<'a> MatchedOrigin<'a> {
    fn as_header_str(self) -> &'a str {
        match self {
            Self::Wildcard => "*",
            Self::Exact(origin) => origin,
        }
    }
}

/// Extracted CORS preflight metadata from an incoming `OPTIONS` request.
#[derive(Clone, Debug)]
pub(crate) struct PreflightRequest {
    origin: Option<String>,
    request_method: Option<String>,
    request_headers: Option<Vec<String>>,
    request_private_network: bool,
}

/// Extracts a single valid UTF-8 `Origin` header from `headers`.
///
/// Returns `None` if `Origin` is absent, duplicated, or non-UTF-8.
pub(crate) fn extract_origin(headers: &HeaderMap) -> Option<String> {
    extract_single_header(headers, &http::header::ORIGIN)
}

/// Detects a CORS preflight request (`OPTIONS` + `Origin` + `Access-Control-Request-Method`).
pub(crate) fn extract_preflight(method: &Method, headers: &HeaderMap) -> Option<PreflightRequest> {
    if *method != Method::OPTIONS
        || !headers.contains_key(http::header::ORIGIN)
        || !headers.contains_key(http::header::ACCESS_CONTROL_REQUEST_METHOD)
    {
        return None;
    }

    let request_headers = parse_requested_headers(headers);
    let request_private_network = extract_single_header(headers, &AC_REQ_PRIVATE_NETWORK)
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    Some(PreflightRequest {
        origin: extract_origin(headers),
        request_method: extract_single_header(
            headers,
            &http::header::ACCESS_CONTROL_REQUEST_METHOD,
        ),
        request_headers,
        request_private_network,
    })
}

/// Matches `raw_origin` against `cors.allow_origins`.
pub(crate) fn match_origin<'a>(
    cors: &CorsConfig,
    raw_origin: &'a str,
) -> Option<MatchedOrigin<'a>> {
    if cors.allow_origins.is_empty() {
        return None;
    }

    if !is_safe_header_token(raw_origin) {
        return None;
    }

    if cors.allow_origins.len() == 1 && cors.allow_origins[0] == "*" && !cors.allow_credentials {
        return Some(MatchedOrigin::Wildcard);
    }

    if let Some(req) = parse_cors_origin(raw_origin, false) {
        for pattern in &cors.allow_origins {
            if pattern == "*" {
                continue;
            }
            if let Some(pat) = parse_cors_origin(pattern, true)
                && req.scheme.eq_ignore_ascii_case(pat.scheme)
                && req.port == pat.port
                && host_matches(req.host, pat.host)
            {
                return Some(MatchedOrigin::Exact(raw_origin));
            }
        }
    }

    if !cors.allow_credentials && cors.allow_origins.iter().any(|p| p == "*") {
        return Some(MatchedOrigin::Wildcard);
    }

    None
}

/// Applies CORS preflight headers to a `204 No Content` response.
pub(crate) fn apply_preflight_headers(
    headers: &mut HeaderMap,
    cors: &CorsConfig,
    preflight: &PreflightRequest,
) {
    clear_cors_allow_headers(headers);
    append_vary(
        headers,
        &[
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ],
    );

    let Some(origin) = preflight
        .origin
        .as_deref()
        .and_then(|o| match_origin(cors, o))
    else {
        return;
    };

    let Some(req_method) = preflight
        .request_method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty() && Method::from_bytes(m.as_bytes()).is_ok())
    else {
        return;
    };
    if !cors
        .allow_methods
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(req_method))
    {
        return;
    }

    let Some(req_headers) = preflight.request_headers.as_deref() else {
        return;
    };
    let allow_all_headers = !cors.allow_credentials && cors.allow_headers.iter().any(|h| h == "*");
    if !req_headers.is_empty()
        && !allow_all_headers
        && !req_headers.iter().all(|req_hdr| {
            cors.allow_headers
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(req_hdr))
        })
    {
        return;
    }

    insert_header(
        headers,
        &http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        origin.as_header_str(),
    );
    if !cors.allow_methods.is_empty() {
        insert_header(
            headers,
            &http::header::ACCESS_CONTROL_ALLOW_METHODS,
            &cors.allow_methods.join(", "),
        );
    }
    if allow_all_headers {
        insert_header(headers, &http::header::ACCESS_CONTROL_ALLOW_HEADERS, "*");
    } else if !cors.allow_headers.is_empty() {
        insert_header(
            headers,
            &http::header::ACCESS_CONTROL_ALLOW_HEADERS,
            &cors.allow_headers.join(", "),
        );
    }
    if cors.allow_credentials {
        insert_header(
            headers,
            &http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            "true",
        );
    }
    if let Some(max_age) = cors.max_age {
        insert_header(
            headers,
            &http::header::ACCESS_CONTROL_MAX_AGE,
            &max_age.as_duration().as_secs().to_string(),
        );
    }
    if cors.allow_private_network && preflight.request_private_network {
        insert_header(headers, &AC_ALLOW_PRIVATE_NETWORK, "true");
    }
}

/// Applies CORS headers to non-preflight responses emitted after route resolution.
pub(crate) fn apply_response_headers(
    headers: &mut HeaderMap,
    cors: &CorsConfig,
    req_origin: Option<&str>,
) {
    clear_cors_allow_headers(headers);
    append_vary(headers, &["Origin"]);

    let Some(origin) = req_origin.and_then(|o| match_origin(cors, o)) else {
        return;
    };

    insert_header(
        headers,
        &http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        origin.as_header_str(),
    );
    if cors.allow_credentials {
        insert_header(
            headers,
            &http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            "true",
        );
    }
    if !cors.expose_headers.is_empty() {
        insert_header(
            headers,
            &http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
            &cors.expose_headers.join(", "),
        );
    }
}

/// Appends header names to `Vary` without duplicating existing tokens or clobbering `Vary: *`.
pub(crate) fn append_vary(headers: &mut HeaderMap, additions: &[&str]) {
    let mut tokens: Vec<String> = Vec::new();
    for val in headers.get_all(http::header::VARY) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if trimmed == "*" {
                    return;
                }
                if !trimmed.is_empty()
                    && !tokens
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(trimmed))
                {
                    tokens.push(trimmed.to_owned());
                }
            }
        }
    }
    for &addition in additions {
        if !tokens
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(addition))
        {
            tokens.push(addition.to_owned());
        }
    }
    if let Ok(value) = HeaderValue::from_str(&tokens.join(", ")) {
        headers.insert(http::header::VARY, value);
    }
}

fn host_matches(req_host: &str, pat_host: &str) -> bool {
    if let Some(suffix) = pat_host.strip_prefix("*.") {
        let suffix_len = suffix.len();
        if req_host.len() <= suffix_len + 1 {
            return false;
        }
        let split = req_host.len() - suffix_len;
        req_host.is_char_boundary(split)
            && req_host.as_bytes()[split - 1] == b'.'
            && req_host[split..].eq_ignore_ascii_case(suffix)
    } else {
        req_host.eq_ignore_ascii_case(pat_host)
    }
}

fn extract_single_header(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::to_owned)
}

fn parse_requested_headers(headers: &HeaderMap) -> Option<Vec<String>> {
    let mut requested = Vec::new();
    for val in headers.get_all(http::header::ACCESS_CONTROL_REQUEST_HEADERS) {
        let raw = val.to_str().ok()?;
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                requested.push(trimmed.to_owned());
            }
        }
    }
    Some(requested)
}

fn is_safe_header_token(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn clear_cors_allow_headers(headers: &mut HeaderMap) {
    headers.remove(http::header::ACCESS_CONTROL_ALLOW_ORIGIN);
    headers.remove(http::header::ACCESS_CONTROL_ALLOW_METHODS);
    headers.remove(http::header::ACCESS_CONTROL_ALLOW_HEADERS);
    headers.remove(http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
    headers.remove(http::header::ACCESS_CONTROL_EXPOSE_HEADERS);
    headers.remove(http::header::ACCESS_CONTROL_MAX_AGE);
    headers.remove(&AC_ALLOW_PRIVATE_NETWORK);
}

fn insert_header(headers: &mut HeaderMap, name: &HeaderName, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        headers.insert(name, val);
    }
}

#[cfg(test)]
mod tests {
    use vaelway_core::types::ConfigDuration;

    use super::*;

    fn wildcard_subdomain_policy() -> CorsConfig {
        CorsConfig {
            allow_origins: vec!["https://*.example.com".to_owned()],
            allow_headers: vec!["Authorization".to_owned(), "Content-Type".to_owned()],
            expose_headers: vec!["X-Request-Id".to_owned()],
            allow_credentials: true,
            max_age: Some(ConfigDuration::from_secs(3600)),
            ..CorsConfig::default()
        }
    }

    #[test]
    fn origin_matcher_handles_wildcard_exact_port_and_rejections() {
        let wildcard_sub = wildcard_subdomain_policy();
        assert_eq!(
            match_origin(&wildcard_sub, "https://api.example.com"),
            Some(MatchedOrigin::Exact("https://api.example.com"))
        );
        assert_eq!(
            match_origin(&wildcard_sub, "https://v1.api.example.com"),
            Some(MatchedOrigin::Exact("https://v1.api.example.com"))
        );
        assert_eq!(
            match_origin(&wildcard_sub, "HTTPS://API.EXAMPLE.COM"),
            Some(MatchedOrigin::Exact("HTTPS://API.EXAMPLE.COM"))
        );
        assert_eq!(match_origin(&wildcard_sub, "https://example.com"), None);
        assert_eq!(
            match_origin(&wildcard_sub, "https://evil-example.com"),
            None
        );
        assert_eq!(match_origin(&wildcard_sub, "http://api.example.com"), None);
        assert_eq!(
            match_origin(&wildcard_sub, "https://api.example.com:8443"),
            None
        );
        assert_eq!(
            match_origin(&wildcard_sub, "https://api.example.com/path"),
            None
        );
        assert_eq!(match_origin(&wildcard_sub, "https://.example.com"), None);
        assert_eq!(match_origin(&wildcard_sub, "null"), None);

        let exact_port = CorsConfig {
            allow_origins: vec!["http://localhost:3000".to_owned()],
            ..CorsConfig::default()
        };
        assert_eq!(
            match_origin(&exact_port, "http://localhost:3000"),
            Some(MatchedOrigin::Exact("http://localhost:3000"))
        );
        assert_eq!(match_origin(&exact_port, "http://localhost"), None);
        assert_eq!(match_origin(&exact_port, "http://localhost:3001"), None);

        let wildcard_any = CorsConfig {
            allow_origins: vec!["*".to_owned()],
            ..CorsConfig::default()
        };
        assert_eq!(
            match_origin(&wildcard_any, "https://anything.example"),
            Some(MatchedOrigin::Wildcard)
        );
        assert_eq!(
            match_origin(&wildcard_any, "null"),
            Some(MatchedOrigin::Wildcard)
        );

        let mixed_wildcard = CorsConfig {
            allow_origins: vec!["*".to_owned(), "https://a.example".to_owned()],
            ..CorsConfig::default()
        };
        assert_eq!(
            match_origin(&mixed_wildcard, "https://a.example"),
            Some(MatchedOrigin::Exact("https://a.example"))
        );
        assert_eq!(
            match_origin(&mixed_wildcard, "null"),
            Some(MatchedOrigin::Wildcard)
        );
        assert_eq!(match_origin(&mixed_wildcard, "bad origin"), None);

        let mixed_credentialed = CorsConfig {
            allow_origins: vec!["*".to_owned(), "https://a.example".to_owned()],
            allow_credentials: true,
            ..CorsConfig::default()
        };
        assert_eq!(match_origin(&mixed_credentialed, "null"), None);
    }

    #[test]
    fn vary_merging_preserves_existing_tokens_without_duplicates() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
        append_vary(&mut headers, &["Origin"]);
        assert_eq!(headers[http::header::VARY], "Accept-Encoding, Origin");

        append_vary(
            &mut headers,
            &[
                "origin",
                "Access-Control-Request-Method",
                "Access-Control-Request-Headers",
            ],
        );
        assert_eq!(
            headers[http::header::VARY],
            "Accept-Encoding, Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
        );

        let mut wildcard_vary = HeaderMap::new();
        wildcard_vary.insert(http::header::VARY, HeaderValue::from_static("*"));
        append_vary(&mut wildcard_vary, &["Origin"]);
        assert_eq!(wildcard_vary[http::header::VARY], "*");
    }

    #[test]
    fn preflight_and_response_headers_enforce_allow_headers_and_strip_conflicts() {
        let mut policy = wildcard_subdomain_policy();
        policy.allow_private_network = true;

        let mut request_headers = HeaderMap::new();
        request_headers.insert(
            http::header::ORIGIN,
            HeaderValue::from_static("https://app.example.com"),
        );
        request_headers.insert(
            http::header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("post"),
        );
        request_headers.insert(
            http::header::ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
        request_headers.insert(&AC_REQ_PRIVATE_NETWORK, HeaderValue::from_static("true"));

        let preflight = extract_preflight(&Method::OPTIONS, &request_headers).expect("preflight");
        let mut out_headers = HeaderMap::new();
        apply_preflight_headers(&mut out_headers, &policy, &preflight);
        assert_eq!(
            out_headers[http::header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(
            out_headers[http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS],
            "true"
        );
        assert_eq!(
            out_headers[http::header::ACCESS_CONTROL_ALLOW_HEADERS],
            "Authorization, Content-Type"
        );
        assert_eq!(out_headers[http::header::ACCESS_CONTROL_MAX_AGE], "3600");
        assert_eq!(out_headers[&AC_ALLOW_PRIVATE_NETWORK], "true");

        // Disallowed requested header omits all Access-Control-Allow-* headers cleanly.
        request_headers.insert(
            http::header::ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("authorization, x-evil"),
        );
        let rejected = extract_preflight(&Method::OPTIONS, &request_headers).expect("preflight");
        let mut rejected_headers = HeaderMap::new();
        apply_preflight_headers(&mut rejected_headers, &policy, &rejected);
        assert!(!rejected_headers.contains_key(http::header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(rejected_headers.contains_key(http::header::VARY));

        // Upstream conflicting headers are replaced cleanly on non-preflight responses.
        let mut upstream = HeaderMap::new();
        upstream.append(
            http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        upstream.append(
            http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("https://stale.example"),
        );
        upstream.insert(
            http::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
        apply_response_headers(&mut upstream, &policy, Some("https://app.example.com"));
        assert_eq!(
            upstream
                .get_all(http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .iter()
                .collect::<Vec<_>>(),
            vec![&HeaderValue::from_static("https://app.example.com")]
        );
        assert_eq!(
            upstream[http::header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "X-Request-Id"
        );
        assert_eq!(upstream[http::header::VARY], "Accept-Encoding, Origin");
    }
}
