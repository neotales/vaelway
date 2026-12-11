//! Embedded single-binary dashboard assets and security headers.

use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use vaelway_core::config::{AdminConfig, DashboardConfig};
use vaelway_core::error::VaelwayError;

use crate::auth::normalize_metrics_path;
use crate::state::AdminState;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLES_CSS: &str = include_str!("../assets/styles.css");
const APP_JS: &str = include_str!("../assets/app.js");

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";

pub(crate) fn normalize_base_path(raw: &str) -> Result<String, VaelwayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaelwayError::Config(
            "dashboard.base_path cannot be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|ch| {
        ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '?' | '#' | '\\' | '\0')
    }) {
        return Err(VaelwayError::Config(format!(
            "dashboard.base_path '{raw}' contains illegal characters"
        )));
    }
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    if with_leading.contains("//") {
        return Err(VaelwayError::Config(format!(
            "dashboard.base_path '{raw}' is not a valid URL path"
        )));
    }
    let normalized = with_leading.trim_end_matches('/').to_owned();
    if vaelway_core::config::normalize_http_path_strict(&normalized)? != normalized {
        return Err(VaelwayError::Config(
            "dashboard.base_path must be canonical".into(),
        ));
    }
    if normalized.is_empty() || normalized == "/" {
        return Err(VaelwayError::Config(
            "dashboard.base_path cannot be '/'".to_owned(),
        ));
    }
    Ok(normalized)
}

pub(crate) fn dashboard_base(config: &DashboardConfig) -> String {
    normalize_base_path(&config.base_path).unwrap_or_else(|_| "/ui".to_owned())
}

pub(crate) fn validate_dashboard(
    dashboard: &DashboardConfig,
    admin: &AdminConfig,
) -> Result<(), VaelwayError> {
    let metrics = normalize_metrics_path(&admin.metrics_path);
    if metrics == "/healthz" || metrics == "/readyz" || metrics.starts_with("/api/") {
        return Err(VaelwayError::Config(format!(
            "admin.metrics_path '{metrics}' collides with a reserved admin route"
        )));
    }
    let base = normalize_base_path(&dashboard.base_path)?;
    if base == "/healthz"
        || base == "/readyz"
        || base == metrics
        || base == "/api"
        || base.starts_with("/api/")
    {
        return Err(VaelwayError::Config(format!(
            "dashboard.base_path '{base}' collides with a reserved admin route"
        )));
    }
    Ok(())
}

pub(crate) fn mount_paths(dashboard: &DashboardConfig) -> Option<DashboardPaths> {
    if !dashboard.enabled {
        return None;
    }
    let base = normalize_base_path(&dashboard.base_path).ok()?;
    Some(DashboardPaths {
        index: base.clone(),
        index_slash: format!("{base}/"),
        css: format!("{base}/styles.css"),
        js: format!("{base}/app.js"),
        base,
    })
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[tokio::test]
    async fn embedded_fonts_keep_the_existing_security_boundary() {
        for font in [
            "plex-400", "plex-500", "plex-600", "plex-700", "mono-400", "mono-500", "mono-600",
        ] {
            let response = styles(Query(FontQuery {
                font: Some(font.into()),
            }))
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "font/woff2");
            assert_eq!(response.headers()[header::CONTENT_SECURITY_POLICY], CSP);
            let bytes = axum::body::to_bytes(response.into_body(), 100_000)
                .await
                .unwrap();
            assert!(bytes.starts_with(b"wOF2"), "{font}");
        }
        let response = styles(Query(FontQuery {
            font: Some("../missing".into()),
        }))
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn dashboard_sources_do_not_require_unsafe_csp_exceptions() {
        assert!(!INDEX_HTML.contains("style="));
        assert!(!INDEX_HTML.contains("<script>"));
        assert!(!APP_JS.contains("innerHTML"));
        assert!(!APP_JS.contains("outerHTML"));
        assert!(!APP_JS.contains("insertAdjacentHTML"));
        assert!(!CSP.contains("unsafe-inline"));
        assert!(!CSP.contains("unsafe-eval"));
        assert!(INDEX_HTML.contains("{{BASE}}/app.js"));
        assert!(INDEX_HTML.contains("{{BASE}}/styles.css"));
    }

    #[test]
    fn disabled_dashboard_cannot_collide_with_api_or_use_noncanonical_paths() {
        for enabled in [false, true] {
            for base in [
                "/",
                "/api",
                "/api/v1",
                "/ui/../api",
                "/ui/%2e%2e/api",
                "/ui/..;/api",
            ] {
                assert!(
                    validate_dashboard(
                        &DashboardConfig {
                            enabled,
                            base_path: base.into()
                        },
                        &AdminConfig::default()
                    )
                    .is_err(),
                    "{enabled}: {base}"
                );
            }
        }
    }
}

/// Concrete dashboard routes derived from [`DashboardConfig::base_path`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DashboardPaths {
    pub(crate) index: String,
    pub(crate) index_slash: String,
    pub(crate) css: String,
    pub(crate) js: String,
    pub(crate) base: String,
}

#[allow(clippy::unused_async)]
pub(crate) async fn index(State(state): State<Arc<AdminState>>) -> Response {
    let base = dashboard_base(&state.dashboard);
    let html = INDEX_HTML.replace("{{BASE}}", &base);
    asset_response("text/html; charset=utf-8", html.into_bytes())
}

#[allow(clippy::unused_async)]
pub(crate) async fn styles(Query(query): Query<FontQuery>) -> Response {
    // Keep fonts on the existing public asset boundary, including custom base paths.
    // Same-origin font URLs need neither data: font permissions nor a relaxed CSP.
    let font: &[u8] = match query.font.as_deref() {
        None => return asset_response("text/css; charset=utf-8", STYLES_CSS.as_bytes().to_vec()),
        Some("license-plex") => {
            return asset_response(
                "text/plain; charset=utf-8",
                include_bytes!("../assets/fonts/OFL-Plex.txt").to_vec(),
            );
        }
        Some("license-mono") => {
            return asset_response(
                "text/plain; charset=utf-8",
                include_bytes!("../assets/fonts/OFL-Mono.txt").to_vec(),
            );
        }
        Some("plex-400") => include_bytes!("../assets/fonts/plex-400.woff2"),
        Some("plex-500") => include_bytes!("../assets/fonts/plex-500.woff2"),
        Some("plex-600") => include_bytes!("../assets/fonts/plex-600.woff2"),
        Some("plex-700") => include_bytes!("../assets/fonts/plex-700.woff2"),
        Some("mono-400") => include_bytes!("../assets/fonts/mono-400.woff2"),
        Some("mono-500") => include_bytes!("../assets/fonts/mono-500.woff2"),
        Some("mono-600") => include_bytes!("../assets/fonts/mono-600.woff2"),
        Some(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    asset_response("font/woff2", font.to_vec())
}

#[derive(serde::Deserialize)]
pub(crate) struct FontQuery {
    font: Option<String>,
}

#[allow(clippy::unused_async)]
pub(crate) async fn script() -> Response {
    asset_response(
        "application/javascript; charset=utf-8",
        APP_JS.as_bytes().to_vec(),
    )
}

fn asset_response(content_type: &'static str, body: Vec<u8>) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    insert_header(headers, header::CONTENT_TYPE, content_type);
    insert_header(headers, header::CONTENT_SECURITY_POLICY, CSP);
    insert_header(headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    insert_header(headers, header::X_FRAME_OPTIONS, "DENY");
    response
}

fn insert_header(headers: &mut axum::http::HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(parsed) = HeaderValue::from_str(value) {
        headers.insert(name, parsed);
    }
}
