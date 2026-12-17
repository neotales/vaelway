//! Authentication middleware for the admin API.
//!
//! Supports permitted no-auth mode, constant-time bearer / `API` key comparison,
//! multi-algorithm `JWT` verification, signed local sessions, and trusted identity proxies.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaelway_core::config::{AdminConfig, JwtAuthConfig, TrustedProxyAuthConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::ip_matcher::ip_matches_net;
use vaelway_observability::TraceContext;
use vaelway_tls::jwt::{JwksCache, JwtVerifier, JwtVerifyError};
use vaelx_audit_core::AuditOutcome;

use crate::error::ApiError;
use crate::state::AdminState;

/// Identifies the principal responsible for an admin request.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AdminActor {
    /// Principal identifier for audit and revision records.
    pub id: String,
    /// Mechanism (`bearer`, `api_key`, `jwt`, `session`, `trusted_proxy`, or `none`).
    pub auth_kind: String,
}

/// Whether admin requests must present credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    /// No credentials are configured, and no-auth is permitted.
    None,
    /// Configured credentials are required on protected admin endpoints.
    Required,
}

/// Compiled authentication material derived from [`AdminConfig`].
#[derive(Clone, Debug)]
pub struct AuthMaterial {
    verifier: Option<JwtVerifier>,
    required_scopes: Vec<String>,
    mode: AuthMode,
}

impl AuthMaterial {
    /// Returns the active authentication mode.
    #[must_use]
    pub const fn mode(&self) -> AuthMode {
        self.mode
    }

    /// Returns configured `JWT` required scopes.
    #[must_use]
    pub fn required_scopes(&self) -> &[String] {
        &self.required_scopes
    }
}

/// Request identity attached by the auth middleware.
#[derive(Clone, Debug)]
pub struct RequestMeta {
    /// Authenticated or anonymous actor.
    pub actor: AdminActor,
    /// Peer socket IP, when the connection info extension is present.
    pub peer_ip: Option<String>,
    /// W3C trace context parsed from `traceparent`, when valid.
    pub trace: Option<TraceContext>,
}

/// Authentication rejection distinguished for `401` versus `403`.
#[derive(Debug)]
pub(crate) enum AuthFailure {
    Unauthorized,
    Forbidden(String),
    Unavailable(String),
}

impl AuthFailure {
    pub(crate) fn into_api_error(self) -> ApiError {
        match self {
            Self::Unauthorized => ApiError::unauthorized("authentication required"),
            Self::Forbidden(message) => ApiError::forbidden(message),
            Self::Unavailable(message) => ApiError::service_unavailable(message),
        }
    }
}

impl From<JwtVerifyError> for AuthFailure {
    fn from(err: JwtVerifyError) -> Self {
        match err {
            JwtVerifyError::Unauthorized(_) => Self::Unauthorized,
            JwtVerifyError::Forbidden(message) => Self::Forbidden(message),
            JwtVerifyError::Unavailable(message) => Self::Unavailable(message),
        }
    }
}

/// Whether the configuration explicitly permits unauthenticated access.
#[must_use]
pub fn permits_no_auth(config: &AdminConfig) -> bool {
    config.bearer_tokens.is_empty()
        && config.jwt.is_none()
        && !config.oidc.as_ref().is_some_and(|o| o.enabled)
        && config.users.is_empty()
        && !config.trusted_proxy.as_ref().is_some_and(|p| p.enabled)
        && (config.bind.ip().is_loopback() || config.allow_insecure_no_auth)
}

/// Compare a presented static token against every configured token.
///
/// Tokens are hashed before constant-time comparison. An empty presented token
/// is never accepted, even if an empty token was configured.
#[must_use]
pub fn matches_static_token(config: &AdminConfig, token: &str) -> bool {
    let digest = Sha256::digest(token.as_bytes());
    let mut matches = subtle::Choice::from(0);
    for expected in &config.bearer_tokens {
        let expected_digest = Sha256::digest(expected.expose().as_bytes());
        matches |= digest.as_slice().ct_eq(expected_digest.as_slice());
    }
    !token.is_empty() && bool::from(matches)
}

/// Validates admin auth configuration and builds the stateless `JWT` verifier.
///
/// # Errors
///
/// Returns [`VaelwayError::Auth`] when `JWT` settings are present but the inline `JWKS` document
/// is missing or invalid, or when a non-loopback bind has neither credentials nor
/// `allow_insecure_no_auth`. Returns [`VaelwayError::Validation`] for invalid account,
/// session, or trusted-proxy settings.
pub fn validate_admin_auth(config: &AdminConfig) -> Result<AuthMaterial, VaelwayError> {
    validate_admin_auth_with_cache(config, Arc::new(JwksCache::new(None)))
}

/// Like [`validate_admin_auth`], but the `JWT` verifier is backed by the
/// shared `jwks_cache` (remote `jwks_url` fetches and disk fallback).
///
/// # Errors
/// Returns the same errors as [`validate_admin_auth`].
pub fn validate_admin_auth_with_cache(
    config: &AdminConfig,
    jwks_cache: Arc<JwksCache>,
) -> Result<AuthMaterial, VaelwayError> {
    config
        .validate_auth_settings()
        .map_err(VaelwayError::Validation)?;
    if config
        .users
        .iter()
        .any(|user| !crate::password::is_valid_argon2id_phc(user.password_hash.expose()))
    {
        return Err(VaelwayError::Auth(
            "admin.users requires supported Argon2id v19 PHC hashes".to_owned(),
        ));
    }
    let (verifier, required_scopes) = match &config.jwt {
        Some(jwt) => (
            Some(build_verifier(jwt, jwks_cache)?),
            jwt.required_scopes.clone(),
        ),
        None => (None, Vec::new()),
    };
    let has_credentials = !config.bearer_tokens.is_empty()
        || verifier.is_some()
        || config.oidc.as_ref().is_some_and(|o| o.enabled)
        || !config.users.is_empty()
        || config.trusted_proxy.as_ref().is_some_and(|p| p.enabled);
    if !has_credentials && !permits_no_auth(config) {
        return Err(VaelwayError::Auth(
            "admin API refuses unauthenticated non-loopback bind; configure bearer_tokens, jwt, oidc, users, or trusted_proxy, or set allow_insecure_no_auth".to_owned(),
        ));
    }
    let mode = if has_credentials {
        AuthMode::Required
    } else {
        AuthMode::None
    };
    Ok(AuthMaterial {
        verifier,
        required_scopes,
        mode,
    })
}

fn build_verifier(
    jwt: &JwtAuthConfig,
    jwks_cache: Arc<JwksCache>,
) -> Result<JwtVerifier, VaelwayError> {
    let has_json = jwt
        .jwks_json
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_url = jwt
        .jwks_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_json && !has_url {
        return Err(VaelwayError::Auth(
            "admin.jwt requires either 'jwks_json' or 'jwks_url'".to_owned(),
        ));
    }
    if let Some(jwks_json) = jwt.jwks_json.as_deref().filter(|s| !s.trim().is_empty()) {
        let valid = serde_json::from_str::<serde_json::Value>(jwks_json)
            .ok()
            .and_then(|v| v.get("keys").cloned())
            .is_some_and(|keys| keys.is_array());
        if !valid {
            return Err(VaelwayError::Auth(
                "admin.jwt.jwks_json is not a valid JWKS document".to_owned(),
            ));
        }
    }
    Ok(JwtVerifier::new(jwt.clone(), jwks_cache))
}

/// Axum middleware enforcing admin authentication and attaching [`AdminActor`].
pub(crate) async fn enforce(
    State(state): State<std::sync::Arc<AdminState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    if !(vaelway_core::config::normalize_http_path_strict(&path).is_ok_and(|p| p == path)
        || request.method() == axum::http::Method::DELETE && is_ip_list_cidr_path(&path))
    {
        return axum::http::StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(filter) = &state.config.ip_filter {
        let denied_by = match peer_addr(&request) {
            Some(peer) => state.ip_lists.matches_filter(filter, peer),
            None => Some("missing_peer".to_owned()),
        };
        if let Some(list) = denied_by {
            metrics::counter!(
                "vaelway_ip_filter_denied_total",
                "scope" => "admin",
                "list" => list
            )
            .increment(1);
            return ApiError::forbidden("forbidden").into_response();
        }
    }
    if is_metrics_path(&state, &path)
        && !state
            .runtime
            .current_config()
            .await
            .observability
            .prometheus_enabled
    {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    let method = request.method().clone();
    if is_public_path(state.as_ref(), &path) {
        return next.run(request).await;
    }
    if !is_protected_path(state.as_ref(), &path) {
        return next.run(request).await;
    }

    let peer_ip = peer_ip(&request);
    let trace = trace_from_headers(request.headers());
    match authenticate_request(
        state.as_ref(),
        request.headers(),
        &method,
        peer_addr(&request),
    )
    .await
    {
        Ok(actor) => {
            let meta = RequestMeta {
                actor: actor.clone(),
                peer_ip,
                trace,
            };
            request.extensions_mut().insert(actor);
            request.extensions_mut().insert(meta);
            next.run(request).await
        }
        Err(failure) => {
            if is_mutating(&method) {
                record_auth_denial(
                    state.as_ref(),
                    &method,
                    &path,
                    peer_ip.as_deref(),
                    trace.as_ref(),
                )
                .await;
            }
            failure.into_api_error().into_response()
        }
    }
}

// Only this protected endpoint treats an encoded slash as CIDR data. Validate the
// entire suffix before relaxing the general ambiguous-path guard; never permit an
// encoded separator in the route prefix or list identifier, or double decoding.
fn is_ip_list_cidr_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/ip-lists/") else {
        return false;
    };
    let Some((name, suffix)) = rest.split_once("/entries/") else {
        return false;
    };
    if !vaelway_core::config::is_valid_ip_list_name(name) || suffix.len() > 128 {
        return false;
    }
    let cidr = suffix
        .replace("%2F", "/")
        .replace("%2f", "/")
        .replace("%3A", ":")
        .replace("%3a", ":");
    vaelway_core::ip_matcher::parse_ip_entry(&cidr, true).is_ok()
}

fn is_public_path(state: &AdminState, path: &str) -> bool {
    if !vaelway_core::config::normalize_http_path_strict(path).is_ok_and(|p| p == path) {
        return false;
    }
    if matches!(
        path,
        "/healthz"
            | "/readyz"
            | "/api/v1/auth/me"
            | "/api/v1/auth/login"
            | "/api/v1/auth/logout"
            | "/api/v1/auth/oidc/login"
            | "/api/v1/auth/oidc/callback"
    ) {
        return true;
    }
    if crate::dashboard::mount_paths(&state.dashboard).is_some_and(|paths| {
        [paths.index, paths.index_slash, paths.css, paths.js]
            .iter()
            .any(|p| p == path)
    }) {
        return true;
    }
    is_metrics_path(state, path) && metrics_open_on_this_bind(state)
}

fn is_protected_path(state: &AdminState, path: &str) -> bool {
    path == "/api/v1" || path.starts_with("/api/v1/") || is_metrics_path(state, path)
}

fn is_metrics_path(state: &AdminState, path: &str) -> bool {
    path == normalize_metrics_path(&state.config.metrics_path)
}

fn metrics_open_on_this_bind(state: &AdminState) -> bool {
    state.config.bearer_tokens.is_empty()
        && state.config.jwt.is_none()
        && !state.config.oidc.as_ref().is_some_and(|o| o.enabled)
        && state.config.users.is_empty()
        && !state
            .config
            .trusted_proxy
            .as_ref()
            .is_some_and(|p| p.enabled)
        && (permits_no_auth(&state.config) || state.config.bind.ip().is_loopback())
}

pub(crate) fn normalize_metrics_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/metrics".to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Returns `true` when `ip` matches either inline `trusted_cidrs` or a named `trusted_lists` entry.
pub(crate) fn is_trusted_admin_proxy_peer(
    state: &AdminState,
    proxy: &TrustedProxyAuthConfig,
    ip: IpAddr,
) -> bool {
    proxy
        .trusted_cidrs
        .iter()
        .any(|net| ip_matches_net(net, ip))
        || state.ip_lists.matches_any_list(&proxy.trusted_lists, ip)
}

fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered credential/session/proxy authentication"
)]
pub(crate) async fn authenticate_request(
    state: &AdminState,
    headers: &HeaderMap,
    method: &Method,
    peer: Option<std::net::IpAddr>,
) -> Result<AdminActor, AuthFailure> {
    if let Some(presented) = presented_credential(headers) {
        return authenticate_credential(&state.config, state.auth(), &presented).await;
    }
    if let Some(token) = crate::session::cookie(headers) {
        let claims = state
            .sessions
            .verify(token)
            .ok_or(AuthFailure::Unauthorized)?;
        if claims.auth_source == "oidc" {
            let Some(oidc) = state.config.oidc.as_ref().filter(|o| o.enabled) else {
                return Err(AuthFailure::Unauthorized);
            };
            if !state
                .sessions
                .credentials_match(&claims, &crate::session::oidc_credential_tag(oidc))
            {
                return Err(AuthFailure::Unauthorized);
            }
            if let Some(oidc) = &state.config.oidc
                && !oidc.required_groups.is_empty()
                && !claims
                    .roles
                    .iter()
                    .any(|g| oidc.required_groups.contains(g))
            {
                return Err(AuthFailure::Unauthorized);
            }
            if is_mutating(method) {
                check_csrf(headers)?;
            }
            return Ok(AdminActor {
                id: format!("user:{}", claims.sub),
                auth_kind: "session".to_owned(),
            });
        }
        let user = state
            .config
            .users
            .iter()
            .find(|user| user.username.eq_ignore_ascii_case(&claims.sub))
            .ok_or(AuthFailure::Unauthorized)?;
        if !state
            .sessions
            .credentials_match(&claims, user.password_hash.expose())
        {
            return Err(AuthFailure::Unauthorized);
        }
        if is_mutating(method) {
            check_csrf(headers)?;
        }
        return Ok(AdminActor {
            id: format!("user:{}", claims.sub),
            auth_kind: "session".to_owned(),
        });
    }
    if let Some(proxy) = &state.config.trusted_proxy
        && proxy.enabled
        && peer.is_some_and(|ip| is_trusted_admin_proxy_peer(state, proxy, ip))
    {
        if let Some(name) = &proxy.shared_secret_header {
            let supplied = headers
                .get(name)
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default();
            let expected = proxy
                .shared_secret
                .as_ref()
                .ok_or(AuthFailure::Unauthorized)?;
            if !bool::from(
                Sha256::digest(supplied.as_bytes())
                    .as_slice()
                    .ct_eq(Sha256::digest(expected.expose().as_bytes()).as_slice()),
            ) {
                return Err(AuthFailure::Unauthorized);
            }
        }
        if let Some(user) = headers
            .get(&proxy.user_header)
            .and_then(|h| h.to_str().ok())
            && !user.is_empty()
            && user.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            let groups = proxy
                .groups_header
                .as_ref()
                .and_then(|name| headers.get(name))
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default();
            if !proxy.required_groups.is_empty()
                && !groups
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .any(|g| proxy.required_groups.iter().any(|required| required == g))
            {
                return Err(AuthFailure::Forbidden(
                    "required proxy group is missing".to_owned(),
                ));
            }
            if is_mutating(method) {
                check_csrf(headers)?;
            }
            return Ok(AdminActor {
                id: format!("proxy:{user}"),
                auth_kind: "trusted_proxy".to_owned(),
            });
        }
    }
    if permits_no_auth(&state.config) {
        return Ok(anonymous_actor());
    }
    Err(AuthFailure::Unauthorized)
}

pub(crate) fn check_csrf(headers: &HeaderMap) -> Result<(), AuthFailure> {
    let requested = headers
        .get("x-vaelway-requested-with")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| !h.trim().is_empty());
    let same_origin = headers
        .get("sec-fetch-site")
        .is_none_or(|h| h == "same-origin" || h == "none");
    if requested && same_origin {
        Ok(())
    } else {
        Err(AuthFailure::Forbidden(
            "session and trusted proxy requests require X-Vaelway-Requested-With and same-origin fetch context"
                .to_owned(),
        ))
    }
}

pub(crate) fn peer_addr(request: &Request) -> Option<std::net::IpAddr> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
}

fn anonymous_actor() -> AdminActor {
    AdminActor {
        id: "anonymous".to_owned(),
        auth_kind: "none".to_owned(),
    }
}

enum Presented<'a> {
    Bearer(&'a str),
    ApiKey(&'a str),
}

fn presented_credential(headers: &HeaderMap) -> Option<Presented<'_>> {
    if let Some(value) = headers.get(header::AUTHORIZATION)
        && let Ok(raw) = value.to_str()
        && let Some(token) = split_bearer(raw)
    {
        return Some(Presented::Bearer(token));
    }
    if let Some(value) = headers.get("x-api-key")
        && let Ok(raw) = value.to_str()
    {
        let token = raw.trim();
        if !token.is_empty() {
            return Some(Presented::ApiKey(token));
        }
    }
    None
}

fn split_bearer(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}

async fn authenticate_credential(
    config: &AdminConfig,
    material: &AuthMaterial,
    presented: &Presented<'_>,
) -> Result<AdminActor, AuthFailure> {
    let token = match presented {
        Presented::Bearer(token) | Presented::ApiKey(token) => *token,
    };
    if matches_static_token(config, token) {
        let auth_kind = match presented {
            Presented::Bearer(_) => "bearer",
            Presented::ApiKey(_) => "api_key",
        };
        return Ok(AdminActor {
            id: bearer_actor_id(token),
            auth_kind: auth_kind.to_owned(),
        });
    }
    if let Presented::Bearer(jwt) = presented
        && let Some(verifier) = &material.verifier
    {
        return verify_jwt(verifier, jwt).await;
    }
    Err(AuthFailure::Unauthorized)
}

fn bearer_actor_id(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut hex = String::with_capacity(8);
    for byte in digest.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("bearer:{hex}")
}

async fn verify_jwt(verifier: &JwtVerifier, token: &str) -> Result<AdminActor, AuthFailure> {
    // Required scopes are enforced by the verifier (`403` on a miss).
    let claims = verifier.verify(token).await.map_err(|err| {
        tracing::debug!(error = %err, "admin jwt verification failed");
        AuthFailure::from(err)
    })?;
    let id = claims
        .sub
        .filter(|sub| !sub.is_empty())
        .unwrap_or_else(|| "jwt".to_owned());
    Ok(AdminActor {
        id,
        auth_kind: "jwt".to_owned(),
    })
}

fn peer_ip(request: &Request) -> Option<String> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
}

fn trace_from_headers(headers: &HeaderMap) -> Option<TraceContext> {
    let traceparent = headers.get("traceparent")?.to_str().ok()?;
    let tracestate = headers
        .get("tracestate")
        .and_then(|value| value.to_str().ok());
    TraceContext::from_traceparent(traceparent, tracestate)
}

async fn record_auth_denial(
    state: &AdminState,
    method: &Method,
    path: &str,
    peer_ip: Option<&str>,
    trace: Option<&TraceContext>,
) {
    let metadata = serde_json::json!({
        "method": method.as_str(),
        "path": path,
        "status": StatusCode::UNAUTHORIZED.as_u16(),
    });
    if let Err(err) = state
        .audit
        .record_mutation(
            "admin.auth.denied",
            None,
            peer_ip,
            trace,
            AuditOutcome::Denied,
            metadata,
        )
        .await
    {
        tracing::error!(error = %err, "failed to record admin auth denial");
    }
}

#[cfg(test)]
mod tests {
    use super::{matches_static_token, permits_no_auth};
    use vaelway_core::config::AdminConfig;

    #[test]
    fn no_auth_requires_loopback_or_explicit_opt_out() {
        let mut config = AdminConfig::default();
        assert!(permits_no_auth(&config));
        config.bind = "0.0.0.0:9090".parse().expect("valid address");
        assert!(!permits_no_auth(&config));
        config.allow_insecure_no_auth = true;
        assert!(permits_no_auth(&config));
    }

    #[test]
    fn token_comparison_rejects_unknown_and_empty_tokens() {
        let config = AdminConfig {
            bearer_tokens: vec!["correct".into(), "".into()],
            ..AdminConfig::default()
        };
        assert!(matches_static_token(&config, "correct"));
        assert!(!matches_static_token(&config, "incorrect"));
        assert!(!matches_static_token(&config, ""));
        assert!(!permits_no_auth(&config));
    }
}
