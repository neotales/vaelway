//! Public authentication discovery, login and logout endpoints.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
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
        "methods": {
            "password": !state.config.users.is_empty(),
            "bearer": !state.config.bearer_tokens.is_empty(),
            "jwt": state.config.jwt.is_some(),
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
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let peer = peer.map(|p| p.0.0.ip());
    if !state.sessions.allow_login(peer) {
        audit(&state, "auth.login", None, peer, false).await;
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            Json(json!({"error": {"message": "too many login attempts"}})),
        )
            .into_response());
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
    let secure = uri.scheme_str() == Some("https")
        || (peer.is_some_and(|ip| {
            ip.is_loopback()
                || state.config.trusted_proxy.as_ref().is_some_and(|p| {
                    p.enabled && crate::auth::is_trusted_admin_proxy_peer(&state, p, ip)
                })
        }) && headers
            .get("x-forwarded-proto")
            .is_some_and(|h| h == "https"));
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

pub(crate) async fn logout(
    State(state): State<Arc<AdminState>>,
    request: Request,
) -> Result<Response, ApiError> {
    if let Some(claims) =
        session::cookie(request.headers()).and_then(|token| state.sessions.verify(token))
    {
        auth::check_csrf(request.headers()).map_err(auth::AuthFailure::into_api_error)?;
        if !state.sessions.revoke(&claims) {
            return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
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
    Ok((
        [(
            header::SET_COOKIE,
            "vaelway_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        )],
        Json(json!({"ok": true})),
    )
        .into_response())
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
