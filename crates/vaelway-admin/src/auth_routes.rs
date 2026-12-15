//! Public authentication discovery, login and logout endpoints.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use vaelx_audit_core::AuditOutcome;
use zeroize::Zeroizing;

use crate::{auth, error::ApiError, session, state::AdminState};

pub(crate) async fn me(
    State(state): State<Arc<AdminState>>,
    request: Request,
) -> Json<serde_json::Value> {
    let actor = auth::authenticate_request(
        &state,
        request.headers(),
        &Method::GET,
        auth::peer_addr(&request),
    )
    .await
    .ok();
    Json(json!({
        "authenticated": actor.is_some(),
        "actor": actor,
        "oidc": state.config.oidc.as_ref().is_some_and(|o| o.enabled),
        "methods": {
            "password": !state.config.users.is_empty(),
            "bearer": !state.config.bearer_tokens.is_empty(),
            "jwt": state.config.jwt.is_some(),
            "oidc": state.config.oidc.as_ref().is_some_and(|o| o.enabled),
            "trusted_proxy": state.config.trusted_proxy.as_ref().is_some_and(|p| p.enabled),
            "no_auth": auth::permits_no_auth(&state.config),
        }
    }))
}

#[derive(Deserialize)]
pub(crate) struct Login {
    username: String,
    password: String,
}

pub(crate) async fn login(
    State(state): State<Arc<AdminState>>,
    peer: Option<axum::extract::Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Json(input): Json<Login>,
) -> Result<Response, ApiError> {
    let password = Zeroizing::new(input.password);
    if state.config.users.is_empty() {
        return Err(ApiError::not_found("password login is not configured"));
    }
    let peer = peer.map(|p| p.0.0.ip());
    if !state.sessions.allow_login(peer) {
        audit(&state, "auth.login", None, peer, false).await;
        let mut response = ApiError::rate_limited("too many login attempts").into_response();
        if let Ok(value) = axum::http::HeaderValue::from_str("60") {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return Ok(response);
    }
    let user = state
        .config
        .users
        .iter()
        .find(|user| user.username.eq_ignore_ascii_case(&input.username))
        .cloned();
    let hash = user.as_ref().map_or_else(
        || state.sessions.dummy_hash.clone(),
        |u| u.password_hash.expose().to_owned(),
    );
    let valid =
        tokio::task::spawn_blocking(move || crate::password::verify_password(&password, &hash))
            .await
            .map_err(|_| ApiError::unauthorized("password verification failed"))?;
    let success = valid && user.is_some();
    audit(
        &state,
        "auth.login",
        user.as_ref()
            .filter(|_| success)
            .map(|u| format!("user:{}", u.username)),
        peer,
        success,
    )
    .await;
    let user = user
        .filter(|_| success)
        .ok_or_else(|| ApiError::unauthorized("invalid username or password"))?;
    let ttl = i64::try_from(state.config.session_ttl.as_duration().as_secs()).unwrap_or(28_800);
    let (token, claims) = state
        .sessions
        .issue(
            user.username.clone(),
            user.roles,
            ttl,
            user.password_hash.expose(),
        )
        .map_err(|_| ApiError::unauthorized("unable to create session"))?;
    let secure = request_is_https(&state, &headers, &uri, peer);
    let cookie = format!(
        "{}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}{}",
        session::COOKIE,
        if secure { "; Secure" } else { "" }
    );
    let expires = OffsetDateTime::from_unix_timestamp(claims.exp)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok());
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({"ok": true, "actor": {"id": format!("user:{}", user.username), "auth_kind": "session"}, "expires_at": expires}))).into_response())
}

fn named_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().find_map(|value| {
        value
            .to_str()
            .ok()
            .and_then(|raw| vaelway_tls::oidc::parse_cookie_value(raw, name))
    })
}

/// Whether this request arrived over HTTPS: directly, or via
/// `X-Forwarded-Proto: https` from a loopback or trusted-proxy peer only.
/// Untrusted peers cannot spoof the `Secure` cookie flag.
pub(crate) fn request_is_https(
    state: &AdminState,
    headers: &HeaderMap,
    uri: &Uri,
    peer_ip: Option<IpAddr>,
) -> bool {
    uri.scheme_str() == Some("https")
        || (peer_ip.is_some_and(|ip| {
            ip.is_loopback()
                || state.config.trusted_proxy.as_ref().is_some_and(|p| {
                    p.enabled && crate::auth::is_trusted_admin_proxy_peer(state, p, ip)
                })
        }) && headers
            .get("x-forwarded-proto")
            .is_some_and(|h| h == "https"))
}

fn oidc_redirect(location: &str) -> Response {
    let mut res = StatusCode::FOUND.into_response();
    if let Ok(value) = axum::http::HeaderValue::try_from(location) {
        res.headers_mut().insert(header::LOCATION, value);
    }
    res
}

/// `GET /api/v1/auth/oidc/login`: start the PKCE flow (404 when disabled).
pub(crate) async fn oidc_login(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    peer: Option<axum::extract::Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let peer_ip = peer.map(|p| p.0.0.ip());
    let Some(config) = state.config.oidc.as_ref().filter(|o| o.enabled) else {
        return ApiError::not_found("OIDC login is not configured").into_response();
    };
    let config = config.clone();
    match state
        .oidc_client
        .start_login(&config, &crate::dashboard::dashboard_base(&state.dashboard))
        .await
    {
        Ok(start) => {
            let mut res = oidc_redirect(&start.authorization_url);
            let cookie = state.oidc_client.build_set_cookie_header(
                &config,
                "tx",
                &start.tx_cookie_value,
                request_is_https(&state, &headers, &uri, peer_ip),
                u64::try_from(vaelway_tls::oidc::TX_TTL_SECS).unwrap_or(300),
            );
            if let Ok(value) = axum::http::HeaderValue::try_from(cookie) {
                res.headers_mut().append(header::SET_COOKIE, value);
            }
            res
        }
        Err(_) => ApiError::service_unavailable("OIDC login is unavailable").into_response(),
    }
}

/// `GET /api/v1/auth/oidc/callback`: finish PKCE, issue `vaelway_session`, audit, redirect.
pub(crate) async fn oidc_callback(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    peer: Option<axum::extract::Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let peer_ip = peer.map(|p| p.0.0.ip());
    let Some(config) = state.config.oidc.as_ref().filter(|o| o.enabled).cloned() else {
        return ApiError::not_found("OIDC login is not configured").into_response();
    };
    let tx_name = vaelway_tls::oidc::cookie_name_for(&config, "tx");
    let Some(tx_value) = named_cookie(&headers, &tx_name) else {
        audit(&state, "auth.login_oidc", None, peer_ip, false).await;
        return ApiError::unauthorized("missing OIDC transaction cookie").into_response();
    };
    let code = vaelway_tls::oidc::parse_query_param(uri.query(), "code").unwrap_or_default();
    let query_state =
        vaelway_tls::oidc::parse_query_param(uri.query(), "state").unwrap_or_default();
    let outcome = match state
        .oidc_client
        .complete_callback(&config, &tx_value, &code, &query_state)
        .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            audit(&state, "auth.login_oidc", None, peer_ip, false).await;
            let api_err = match &err {
                vaelway_tls::oidc::OidcError::Forbidden(message) => {
                    ApiError::forbidden(message.clone())
                }
                vaelway_tls::oidc::OidcError::Unavailable(message) => {
                    ApiError::service_unavailable(message.clone())
                }
                vaelway_tls::oidc::OidcError::Unauthorized(message) => {
                    ApiError::unauthorized(message.clone())
                }
            };
            return api_err.into_response();
        }
    };
    let subject = outcome
        .email
        .clone()
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| outcome.session.sub.clone());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if outcome.session.exp <= now {
        audit(&state, "auth.login_oidc", None, peer_ip, false).await;
        return ApiError::unauthorized("OIDC session has expired").into_response();
    }
    let ttl = (outcome.session.exp - now).clamp(1, 30 * 86_400);
    let Ok((token, _claims)) = state.sessions.issue_oidc(
        subject.clone(),
        outcome.groups.clone(),
        ttl,
        &session::oidc_credential_tag(&config),
    ) else {
        audit(&state, "auth.login_oidc", None, peer_ip, false).await;
        return ApiError::service_unavailable("unable to create session").into_response();
    };
    audit(
        &state,
        "auth.login_oidc",
        Some(format!("user:{subject}")),
        peer_ip,
        true,
    )
    .await;
    let secure = request_is_https(&state, &headers, &uri, peer_ip);
    let session_cookie = format!(
        "{}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}{}",
        session::COOKIE,
        if secure { "; Secure" } else { "" }
    );
    let mut res = oidc_redirect(&outcome.return_to);
    if let Ok(value) = axum::http::HeaderValue::try_from(session_cookie) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    let clear = state
        .oidc_client
        .build_clear_cookie_header(&config, "tx", secure);
    if let Ok(value) = axum::http::HeaderValue::try_from(clear) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    res
}

pub(crate) async fn logout(
    State(state): State<Arc<AdminState>>,
    request: Request,
) -> Result<Response, ApiError> {
    if let Some(claims) =
        session::cookie(request.headers()).and_then(|token| state.sessions.verify(token))
    {
        auth::check_csrf(request.headers()).map_err(auth::AuthFailure::into_api_error)?;
        if !state.sessions.revoke(&claims) {
            return Err(ApiError::service_unavailable("unable to revoke session"));
        }
        audit(
            &state,
            "auth.logout",
            Some(format!("user:{}", claims.sub)),
            auth::peer_addr(&request),
            true,
        )
        .await;
    }
    let secure = request_is_https(
        &state,
        request.headers(),
        request.uri(),
        auth::peer_addr(&request),
    );
    let cookie = format!(
        "vaelway_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    );
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({"ok": true}))).into_response())
}

async fn audit(
    state: &AdminState,
    action: &str,
    actor: Option<String>,
    peer: Option<std::net::IpAddr>,
    success: bool,
) {
    let peer = peer.map(|ip| ip.to_string());
    if let Err(error) = state
        .audit
        .record_mutation(
            action,
            actor.as_deref(),
            peer.as_deref(),
            None,
            if success {
                AuditOutcome::Ok
            } else {
                AuditOutcome::Denied
            },
            json!({"success": success}),
        )
        .await
    {
        tracing::error!(%error, "failed to audit authentication");
    }
}
