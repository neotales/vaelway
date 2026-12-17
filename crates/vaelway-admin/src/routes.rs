//! Admin REST routes.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::Router;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use serde::Deserialize;
use serde::Serialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use vaelway_core::config::VaelwayConfig;
use vaelway_core::error::VaelwayError;
use vaelway_core::schema::vaelway_config_json_schema;
use vaelway_core::traits::{
    CertMetadata, PromoteSlotRequest, ProxyRuntimeStatus, RollbackRequest, ShiftWeightsRequest,
    StageSlotRequest,
};
use vaelx_audit_core::{AuditOutcome, AuditQuery};

use crate::VERSION;
use crate::auth::{RequestMeta, enforce, normalize_metrics_path};
use crate::dashboard::{self, mount_paths};
use crate::error::ApiError;
use crate::openapi::build_openapi_spec;
use crate::state::AdminState;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[path = "resources.rs"]
mod resources;

pub(crate) fn router(state: Arc<AdminState>) -> Router {
    let metrics_path = normalize_metrics_path(&state.config.metrics_path);
    let mut router = Router::new()
        .route("/api/v1/auth/me", get(crate::auth_routes::me))
        .route("/api/v1/auth/login", post(crate::auth_routes::login))
        .route("/api/v1/auth/logout", post(crate::auth_routes::logout))
        .route(
            "/api/v1/auth/oidc/login",
            get(crate::auth_routes::oidc_login),
        )
        .route(
            "/api/v1/auth/oidc/callback",
            get(crate::auth_routes::oidc_callback),
        )
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/schema/config", get(config_schema))
        .route("/api/v1/status", get(status))
        .route("/api/v1/metrics/summary", get(metrics_summary))
        .route("/api/v1/config", get(get_config).put(put_config))
        .route("/api/v1/config/reload", post(reload_config))
        .route("/api/v1/routes", get(list_routes))
        .route(
            "/api/v1/routes/{name}",
            get(resources::get_route)
                .put(resources::put_route)
                .delete(resources::delete_route),
        )
        .route(
            "/api/v1/services/{name}",
            get(resources::get_service)
                .put(resources::put_service)
                .delete(resources::delete_service),
        )
        .route(
            "/api/v1/tcp-services/{name}",
            get(resources::get_tcp_service)
                .put(resources::put_tcp_service)
                .delete(resources::delete_tcp_service),
        )
        .route("/api/v1/services", get(list_services))
        .route("/api/v1/tcp-services", get(list_tcp_services))
        .route("/api/v1/ip-lists", get(list_ip_lists))
        .route(
            "/api/v1/ip-lists/{name}/entries",
            get(list_ip_list_entries)
                .post(add_ip_list_entry)
                .delete(delete_ip_list_entry),
        )
        .route("/api/v1/ip-lists/{name}/refresh", post(refresh_ip_list))
        .route(
            "/api/v1/ip-lists/{name}/entries/{*cidr}",
            delete(delete_ip_list_entry_path),
        )
        .route("/api/v1/deployments", get(list_deployments))
        .route("/api/v1/deployments/{service}/stage", post(stage_slot))
        .route("/api/v1/deployments/{service}/shift", post(shift_weights))
        .route("/api/v1/deployments/{service}/promote", post(promote_slot))
        .route(
            "/api/v1/deployments/{service}/rollback",
            post(rollback_service),
        )
        .route("/api/v1/revisions", get(list_revisions))
        .route(
            "/api/v1/revisions/{revision_id}/rollback",
            post(rollback_revision),
        )
        .route("/api/v1/certs", get(list_certs))
        .route("/api/v1/certs/import", post(resources::import_cert))
        .route(
            "/api/v1/certs/{id}",
            axum::routing::delete(resources::delete_cert),
        )
        .route("/api/v1/certs/issue", post(issue_certs))
        .route("/api/v1/certs/renew", post(renew_certs))
        .route("/api/v1/certs/self-signed", post(self_signed_cert))
        .route("/api/v1/audit", get(query_audit))
        .fallback(not_found);

    if is_mountable_metrics_path(&metrics_path) {
        router = router.route(&metrics_path, get(metrics));
    }
    if let Some(paths) = mount_paths(&state.dashboard) {
        router = router
            .route(&paths.index, get(dashboard::index))
            .route(&paths.index_slash, get(dashboard::index))
            .route(&paths.css, get(dashboard::styles))
            .route(&paths.js, get(dashboard::script));
    }

    router
        .layer(axum::middleware::from_fn_with_state(state.clone(), enforce))
        .with_state(state)
}

fn is_mountable_metrics_path(path: &str) -> bool {
    path != "/healthz" && path != "/readyz" && !path.starts_with("/api/")
}

#[allow(clippy::unused_async)]
async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

#[allow(clippy::unused_async)]
async fn readyz(State(state): State<Arc<AdminState>>) -> ResponseLike {
    if state.ready.load(Ordering::Relaxed)
        && state
            .proxy_status
            .snapshot_status()
            .await
            .listeners
            .iter()
            .all(|listener| listener.listening)
    {
        ResponseLike::Ready
    } else {
        ResponseLike::NotReady
    }
}

enum ResponseLike {
    Ready,
    NotReady,
}

impl axum::response::IntoResponse for ResponseLike {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Ready => (StatusCode::OK, Json(json!({ "status": "ready" }))).into_response(),
            Self::NotReady => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "not_ready" })),
            )
                .into_response(),
        }
    }
}

async fn metrics(State(state): State<Arc<AdminState>>) -> axum::response::Response {
    if !state
        .runtime
        .current_config()
        .await
        .observability
        .prometheus_enabled
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    text_response(PROMETHEUS_CONTENT_TYPE, state.metrics.render())
}

#[allow(clippy::unused_async)]
async fn openapi() -> Json<Value> {
    Json(build_openapi_spec())
}

#[allow(clippy::unused_async)]
async fn config_schema() -> Json<Value> {
    Json(vaelway_config_json_schema())
}

async fn status(State(state): State<Arc<AdminState>>) -> Json<StatusBody> {
    let runtime = state.proxy_status.snapshot_status().await;
    let provider_health = state.runtime.provider_health().await;
    Json(StatusBody {
        runtime,
        provider_health,
        version: VERSION,
    })
}

#[derive(Serialize)]
struct StatusBody {
    #[serde(flatten)]
    runtime: ProxyRuntimeStatus,
    provider_health: Vec<vaelway_core::traits::ProviderHealth>,
    version: &'static str,
}

#[allow(clippy::unused_async)]
async fn metrics_summary(
    State(state): State<Arc<AdminState>>,
) -> Json<vaelway_observability::MetricsSummary> {
    Json(state.metrics.summary())
}

async fn get_config(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> axum::response::Response {
    let config = state.runtime.current_config().await;
    resources::conditional_get(&config.redacted_json(), &headers)
}

async fn put_config(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Query(query): Query<ReasonQuery>,
    Json(config): Json<VaelwayConfig>,
) -> Result<axum::response::Response, ApiError> {
    let _guard = state.config_mutation.lock().await;
    let reason = first_reason(
        query.reason,
        header_reason(&headers),
        "apply config via admin API",
    );
    let result = async {
        resources::check_match(
            &headers,
            Some(&state.runtime.current_config().await.redacted_json()),
        )?;
        validate_and_apply(&state, &meta, &reason, config).await
    }
    .await;
    let value = finish_mutation(
        &state,
        &meta,
        "admin.config.apply",
        "PUT",
        "/api/v1/config",
        json!({ "reason": reason }),
        result,
    )
    .await?;
    Ok(resources::with_etag(
        value.into_response(),
        &state.runtime.current_config().await.redacted_json(),
    ))
}

async fn validate_and_apply(
    state: &AdminState,
    meta: &RequestMeta,
    reason: &str,
    mut config: VaelwayConfig,
) -> Result<Value, ApiError> {
    config.preserve_redacted_secrets_from(&state.runtime.current_config().await);
    config
        .resolve_secret_env_vars_from_env()
        .map_err(VaelwayError::Validation)?;
    if let Err(issues) = config.validate() {
        return Err(VaelwayError::Validation(issues).into());
    }
    let revision_id = state
        .runtime
        .apply_config_patch(&meta.actor.id, reason, config)
        .await?;
    Ok(json!({ "revision_id": revision_id, "status": "applied" }))
}

async fn reload_config(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let _guard = state.config_mutation.lock().await;
    let parsed = optional_json::<ReasonBody>(&body)?;
    let reason = first_reason(
        parsed.reason,
        header_reason(&headers),
        "reload config via admin API",
    );
    let result = reload_revision(&state, &meta).await;
    finish_mutation(
        &state,
        &meta,
        "admin.config.reload",
        "POST",
        "/api/v1/config/reload",
        json!({ "reason": reason }),
        result,
    )
    .await
}

async fn reload_revision(state: &AdminState, meta: &RequestMeta) -> Result<Value, ApiError> {
    let revision_id = state.runtime.trigger_reload(&meta.actor.id).await?;
    Ok(json!({ "revision_id": revision_id }))
}

async fn list_routes(State(state): State<Arc<AdminState>>) -> Json<Vec<RouteView>> {
    let config = state.runtime.current_config().await;
    let routes = config
        .routes
        .iter()
        .map(|(name, route)| RouteView {
            name: name.clone(),
            hosts: route.hosts.clone(),
            paths: route.paths.clone(),
            methods: route.methods.clone(),
            service: route.service.clone(),
            priority: route.priority,
            websocket: route.websocket,
        })
        .collect();
    Json(routes)
}

#[derive(Serialize)]
struct RouteView {
    name: String,
    hosts: Vec<String>,
    paths: Vec<String>,
    methods: Vec<String>,
    service: String,
    priority: i32,
    websocket: bool,
}

async fn list_services(State(state): State<Arc<AdminState>>) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current_config().await;
    let mut services = Vec::new();
    for (name, service) in &config.services {
        let mut value =
            serde_json::to_value(service).map_err(|err| VaelwayError::Internal(err.to_string()))?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("name".to_owned(), json!(name));
        }
        services.push(value);
    }
    let upstream_health = state.proxy_status.upstream_health().await;
    Ok(Json(json!({
        "services": services,
        "upstream_health": upstream_health,
    })))
}

async fn list_tcp_services(
    State(state): State<Arc<AdminState>>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let config = state.runtime.current_config().await;
    let mut services = Vec::new();
    for (name, service) in &config.tcp_services {
        let mut value =
            serde_json::to_value(service).map_err(|err| VaelwayError::Internal(err.to_string()))?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("name".to_owned(), json!(name));
        }
        services.push(value);
    }
    Ok(Json(services))
}

#[allow(clippy::unused_async)]
async fn list_ip_lists(
    State(state): State<Arc<AdminState>>,
) -> Json<Vec<vaelway_core::ip_lists::IpListStatus>> {
    Json(state.ip_lists.statuses())
}

#[allow(clippy::unused_async)]
async fn list_ip_list_entries(
    State(state): State<Arc<AdminState>>,
    Path(name): Path<String>,
    Query(query): Query<IpListEntriesQuery>,
) -> Result<Json<Value>, ApiError> {
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(100);
    if limit == 0 || limit > 1000 {
        return Err(ApiError::bad_request("limit must be between 1 and 1000"));
    }
    let status = state
        .ip_lists
        .status(&name)
        .ok_or_else(|| ApiError::not_found(format!("ip_list '{name}'")))?;
    let (total, entries) = state
        .ip_lists
        .entries(&name, offset, limit)
        .ok_or_else(|| ApiError::not_found(format!("ip_list '{name}'")))?;
    Ok(Json(json!({
        "name": name,
        "source": status.source,
        "total": total,
        "offset": offset,
        "limit": limit,
        "entries": entries,
    })))
}

async fn add_ip_list_entry(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Path(name): Path<String>,
    Json(body): Json<IpListBanBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let path = format!("/api/v1/ip-lists/{name}/entries");
    let mut audit_meta = json!({ "list": name, "cidr": body.cidr });
    let result = async {
        if body
            .ttl
            .is_some_and(|duration| duration.as_duration().is_zero())
        {
            return Err(ApiError::bad_request("ttl must be greater than 0"));
        }
        let cidr = vaelway_core::ip_matcher::parse_ip_entry(&body.cidr, true)
            .map_err(ApiError::bad_request)?;
        let cidr = vaelway_core::ip_matcher::normalize_ip_net(cidr);
        let ttl = match body.ttl {
            Some(ttl) => Some(ttl),
            None => match state.runtime.current_config().await.ip_lists.get(&name) {
                Some(vaelway_core::config::IpListConfig::Api { default_ttl, .. }) => *default_ttl,
                _ => None,
            },
        };
        audit_meta["cidr"] = json!(cidr.to_string());
        if let Some(ttl) = ttl {
            audit_meta["ttl"] = json!(ttl);
        }
        if let Some(reason) = &body.reason {
            audit_meta["reason"] = json!(reason);
        }
        let entry = state
            .ip_list_ops
            .add_entry(&name, cidr, ttl, body.reason)
            .await?;
        serde_json::to_value(entry)
            .map_err(|err| ApiError::from(VaelwayError::Internal(err.to_string())))
    }
    .await;
    finish_mutation(
        &state,
        &meta,
        "admin.ip_list.ban",
        "POST",
        &path,
        audit_meta,
        result,
    )
    .await
    .map(|body| (StatusCode::CREATED, body))
}

async fn delete_ip_list_entry_path(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Path((name, cidr)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    delete_ip_list_entry(
        State(state),
        Extension(meta),
        Path(name),
        Query(IpListUnbanQuery { cidr }),
    )
    .await
}

async fn delete_ip_list_entry(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Path(name): Path<String>,
    Query(query): Query<IpListUnbanQuery>,
) -> Result<Json<Value>, ApiError> {
    let path = format!("/api/v1/ip-lists/{name}/entries");
    let mut audit_meta = json!({ "list": name, "cidr": query.cidr });
    let result = async {
        let cidr = vaelway_core::ip_matcher::parse_ip_entry(&query.cidr, true)
            .map_err(ApiError::bad_request)?;
        let canonical = vaelway_core::ip_matcher::normalize_ip_net(cidr);
        audit_meta["cidr"] = json!(canonical.to_string());
        let removed = state.ip_list_ops.remove_entry(&name, canonical).await?;
        if !removed {
            return Err(ApiError::not_found(format!(
                "entry '{canonical}' not found in ip_list '{name}'"
            )));
        }
        Ok(json!({
            "ok": true,
            "name": name,
            "cidr": canonical,
        }))
    }
    .await;
    finish_mutation(
        &state,
        &meta,
        "admin.ip_list.unban",
        "DELETE",
        &path,
        audit_meta,
        result,
    )
    .await
}

async fn refresh_ip_list(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let path = format!("/api/v1/ip-lists/{name}/refresh");
    let result = async {
        let status = state.ip_list_ops.refresh(&name).await?;
        serde_json::to_value(status)
            .map_err(|err| ApiError::from(VaelwayError::Internal(err.to_string())))
    }
    .await;
    finish_mutation(
        &state,
        &meta,
        "admin.ip_list.refresh",
        "POST",
        &path,
        json!({ "list": name }),
        result,
    )
    .await
}

async fn list_deployments(
    State(state): State<Arc<AdminState>>,
) -> Json<Vec<vaelway_core::traits::ServiceDeploymentView>> {
    sync_deployments(&state).await;
    Json(state.deployments.list_deployments())
}

async fn stage_slot(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(service): Path<String>,
    Json(mut body): Json<StageSlotRequest>,
) -> Result<Json<Value>, ApiError> {
    body.actor = Some(meta.actor.id.clone());
    apply_header_reason(&mut body.reason, &headers);
    let path = format!("/api/v1/deployments/{service}/stage");
    let result = stage_now(&state, &meta, &service, body).await;
    finish_mutation(
        &state,
        &meta,
        "admin.deployments.stage",
        "POST",
        &path,
        json!({ "service": service }),
        result,
    )
    .await
}

async fn stage_now(
    state: &AdminState,
    meta: &RequestMeta,
    service: &str,
    body: StageSlotRequest,
) -> Result<Value, ApiError> {
    sync_deployments(state).await;
    let revision = state
        .deployments
        .stage_slot(service, body, &meta.actor.id)
        .await?;
    revision_value(&revision)
}

async fn shift_weights(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(service): Path<String>,
    Json(mut body): Json<ShiftWeightsRequest>,
) -> Result<Json<Value>, ApiError> {
    body.actor = Some(meta.actor.id.clone());
    apply_header_reason(&mut body.reason, &headers);
    let path = format!("/api/v1/deployments/{service}/shift");
    let result = shift_now(&state, &meta, &service, body).await;
    finish_mutation(
        &state,
        &meta,
        "admin.deployments.shift",
        "POST",
        &path,
        json!({ "service": service }),
        result,
    )
    .await
}

async fn shift_now(
    state: &AdminState,
    meta: &RequestMeta,
    service: &str,
    body: ShiftWeightsRequest,
) -> Result<Value, ApiError> {
    sync_deployments(state).await;
    let revision = state
        .deployments
        .shift_weights(service, body, &meta.actor.id, state.health_checker.as_ref())
        .await?;
    revision_value(&revision)
}

async fn promote_slot(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(service): Path<String>,
    Json(mut body): Json<PromoteSlotRequest>,
) -> Result<Json<Value>, ApiError> {
    body.actor = Some(meta.actor.id.clone());
    apply_header_reason(&mut body.reason, &headers);
    let path = format!("/api/v1/deployments/{service}/promote");
    let result = promote_now(&state, &meta, &service, body).await;
    finish_mutation(
        &state,
        &meta,
        "admin.deployments.promote",
        "POST",
        &path,
        json!({ "service": service }),
        result,
    )
    .await
}

async fn promote_now(
    state: &AdminState,
    meta: &RequestMeta,
    service: &str,
    body: PromoteSlotRequest,
) -> Result<Value, ApiError> {
    sync_deployments(state).await;
    let revision = state
        .deployments
        .promote_slot(service, body, &meta.actor.id, state.health_checker.as_ref())
        .await?;
    revision_value(&revision)
}

async fn rollback_service(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(service): Path<String>,
    Json(mut body): Json<RollbackRequest>,
) -> Result<Json<Value>, ApiError> {
    body.actor = Some(meta.actor.id.clone());
    apply_header_reason(&mut body.reason, &headers);
    let path = format!("/api/v1/deployments/{service}/rollback");
    let result = rollback_service_now(&state, &meta, &service, body).await;
    finish_mutation(
        &state,
        &meta,
        "admin.deployments.rollback",
        "POST",
        &path,
        json!({ "service": service }),
        result,
    )
    .await
}

async fn rollback_service_now(
    state: &AdminState,
    meta: &RequestMeta,
    service: &str,
    body: RollbackRequest,
) -> Result<Value, ApiError> {
    sync_deployments(state).await;
    let revision = state
        .deployments
        .rollback_service(service, body, &meta.actor.id)
        .await?;
    revision_value(&revision)
}

#[allow(clippy::unused_async)]
async fn list_revisions(
    State(state): State<Arc<AdminState>>,
    Query(query): Query<RevisionQuery>,
) -> Json<Vec<vaelway_core::traits::RevisionRecord>> {
    let service = query
        .service
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    Json(
        state
            .deployments
            .ledger()
            .list_revisions(query.limit, service),
    )
}

async fn rollback_revision(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
    Path(revision_id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let _guard = state.config_mutation.lock().await;
    let parsed = optional_json::<RollbackRequest>(&body)?;
    let reason = first_reason(
        parsed.reason,
        header_reason(&headers),
        "rollback config revision via admin API",
    );
    let path = format!("/api/v1/revisions/{revision_id}/rollback");
    let result = rollback_revision_now(&state, &meta, &revision_id, &reason).await;
    finish_mutation(
        &state,
        &meta,
        "admin.revisions.rollback",
        "POST",
        &path,
        json!({ "revision_id": revision_id, "reason": reason }),
        result,
    )
    .await
}

async fn rollback_revision_now(
    state: &AdminState,
    meta: &RequestMeta,
    revision_id: &str,
    reason: &str,
) -> Result<Value, ApiError> {
    let new_id = state
        .runtime
        .rollback_config_revision(&meta.actor.id, revision_id, reason)
        .await?;
    Ok(json!({ "revision_id": new_id, "status": "rolled_back" }))
}

async fn list_certs(State(state): State<Arc<AdminState>>) -> Result<Json<Vec<Value>>, ApiError> {
    let now = OffsetDateTime::now_utc();
    let certs = state.cert_store.list().await?;
    let mut views = Vec::with_capacity(certs.len());
    for cert in certs {
        views.push(cert_view(&cert, now)?);
    }
    Ok(Json(views))
}

async fn issue_certs(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Json(body): Json<DomainsBody>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let result = if let Err(err) = require_domains(&body.domains) {
        Err(err)
    } else {
        issue_now(&state, body.domains).await
    };
    finish_mutation(
        &state,
        &meta,
        "admin.certs.issue",
        "POST",
        "/api/v1/certs/issue",
        json!({}),
        result,
    )
    .await
}

async fn issue_now(state: &AdminState, domains: Vec<String>) -> Result<Vec<Value>, ApiError> {
    let issued = state.acme.issue_domains(domains).await?;
    cert_views(&issued)
}

async fn renew_certs(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    body: axum::body::Bytes,
) -> Result<Json<Vec<Value>>, ApiError> {
    let parsed = optional_json::<RenewBody>(&body)?;
    let result = renew_now(&state, parsed.force).await;
    finish_mutation(
        &state,
        &meta,
        "admin.certs.renew",
        "POST",
        "/api/v1/certs/renew",
        json!({ "force": parsed.force }),
        result,
    )
    .await
}

async fn renew_now(state: &AdminState, force: bool) -> Result<Vec<Value>, ApiError> {
    let renewed = state.acme.renew_all_due(force).await?;
    cert_views(&renewed)
}

async fn self_signed_cert(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Json(body): Json<SelfSignedBody>,
) -> Result<Json<Value>, ApiError> {
    let result = if let Err(err) = require_domains(&body.domains) {
        Err(err)
    } else if body.days == 0 {
        Err(ApiError::bad_request(
            "self-signed certificate days must be greater than 0",
        ))
    } else {
        self_signed_now(&state, body).await
    };
    finish_mutation(
        &state,
        &meta,
        "admin.certs.self_signed",
        "POST",
        "/api/v1/certs/self-signed",
        json!({}),
        result,
    )
    .await
}

async fn self_signed_now(state: &AdminState, body: SelfSignedBody) -> Result<Value, ApiError> {
    let issued = state
        .acme
        .generate_self_signed(body.domains, body.days)
        .await?;
    cert_view(&issued, OffsetDateTime::now_utc())
}

async fn query_audit(
    State(state): State<Arc<AdminState>>,
    Query(params): Query<AuditParams>,
) -> Result<Json<Value>, ApiError> {
    let query = audit_query(&params)?;
    let page = state
        .audit
        .query_with(&query)
        .await
        .map_err(VaelwayError::from)?;
    let shown = u64::try_from(page.records.len()).unwrap_or(u64::MAX);
    let next_offset = query.offset.saturating_add(shown);
    let next_cursor = (next_offset < page.total).then(|| next_offset.to_string());
    Ok(Json(json!({
        "total": page.total,
        "chain_valid": page.chain_valid,
        "records": page.records,
        "next_cursor": next_cursor,
    })))
}

fn audit_query(params: &AuditParams) -> Result<AuditQuery, ApiError> {
    let mut query = AuditQuery::new().limit(params.limit.unwrap_or(50));
    if let Some(prefix) = params
        .name_prefix
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        query = query.name_prefix(prefix);
    }
    if let Some(raw) = params
        .outcome
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let outcome = AuditOutcome::parse(raw)
            .ok_or_else(|| ApiError::bad_request("outcome must be one of ok, denied, or error"))?;
        query = query.outcome(outcome);
    }
    query = query.offset(audit_offset(params)?);
    Ok(query)
}

fn audit_offset(params: &AuditParams) -> Result<u64, ApiError> {
    if let Some(offset) = params.offset {
        return Ok(offset);
    }
    let Some(cursor) = params.cursor.as_deref().map(str::trim) else {
        return Ok(0);
    };
    if cursor.is_empty() {
        return Ok(0);
    }
    cursor
        .parse::<u64>()
        .map_err(|_| ApiError::bad_request("cursor must be a numeric offset"))
}

#[allow(clippy::unused_async)]
async fn not_found() -> ApiError {
    ApiError::not_found("route not found")
}

#[derive(Debug, Default, Deserialize)]
struct IpListEntriesQuery {
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct IpListBanBody {
    cidr: String,
    #[serde(default)]
    ttl: Option<vaelway_core::types::ConfigDuration>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpListUnbanQuery {
    cidr: String,
}

#[derive(Debug, Default, Deserialize)]
struct ReasonQuery {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ReasonBody {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RevisionQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    service: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AuditParams {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    name_prefix: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DomainsBody {
    domains: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RenewBody {
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Deserialize)]
struct SelfSignedBody {
    domains: Vec<String>,
    #[serde(default = "default_cert_days")]
    days: u32,
}

const fn default_cert_days() -> u32 {
    90
}

fn require_domains(domains: &[String]) -> Result<(), ApiError> {
    if domains.iter().any(|domain| !domain.trim().is_empty()) {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "domains must contain at least one name",
        ))
    }
}

fn cert_views(certs: &[CertMetadata]) -> Result<Vec<Value>, ApiError> {
    let now = OffsetDateTime::now_utc();
    certs.iter().map(|cert| cert_view(cert, now)).collect()
}

fn cert_view(cert: &CertMetadata, now: OffsetDateTime) -> Result<Value, ApiError> {
    let days_remaining = (cert.not_after - now).whole_days();
    let mut value =
        serde_json::to_value(cert).map_err(|err| VaelwayError::Internal(err.to_string()))?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("days_remaining".to_owned(), json!(days_remaining));
    }
    Ok(value)
}

fn revision_value(revision: &vaelway_core::traits::RevisionRecord) -> Result<Value, ApiError> {
    serde_json::to_value(revision).map_err(|err| VaelwayError::Internal(err.to_string()).into())
}

async fn sync_deployments(state: &AdminState) {
    let config = state.runtime.current_config().await;
    state.deployments.sync_from_config(&config);
}

fn header_reason(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-change-reason")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn apply_header_reason(reason: &mut Option<String>, headers: &HeaderMap) {
    if reason.as_deref().is_none_or(str::is_empty) {
        *reason = header_reason(headers);
    }
}

fn first_reason(
    primary: Option<String>,
    secondary: Option<String>,
    default_reason: &str,
) -> String {
    primary
        .or(secondary)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default_reason.to_owned())
}

fn optional_json<T>(body: &[u8]) -> Result<T, ApiError>
where
    T: Default + for<'de> Deserialize<'de>,
{
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|err| ApiError::bad_request(err.to_string()))
}

async fn finish_mutation<T>(
    state: &AdminState,
    meta: &RequestMeta,
    action: &str,
    method: &str,
    path: &str,
    mut metadata: Value,
    result: Result<T, ApiError>,
) -> Result<Json<T>, ApiError>
where
    T: Serialize,
{
    match result {
        Ok(value) => {
            insert_meta(&mut metadata, method, path, &meta.actor.auth_kind, None);
            record_audit(state, meta, action, AuditOutcome::Ok, metadata).await?;
            Ok(Json(value))
        }
        Err(err) => {
            let outcome = if err.status() == StatusCode::UNAUTHORIZED
                || err.status() == StatusCode::FORBIDDEN
            {
                AuditOutcome::Denied
            } else {
                AuditOutcome::Error
            };
            insert_meta(
                &mut metadata,
                method,
                path,
                &meta.actor.auth_kind,
                Some(err.message()),
            );
            if let Err(audit_err) = record_audit(state, meta, action, outcome, metadata).await {
                tracing::error!(error = %audit_err, "failed to record failed admin mutation");
            }
            Err(err)
        }
    }
}

fn insert_meta(
    metadata: &mut Value,
    method: &str,
    path: &str,
    auth_kind: &str,
    error: Option<String>,
) {
    let Some(obj) = metadata.as_object_mut() else {
        return;
    };
    obj.insert("method".to_owned(), json!(method));
    obj.insert("path".to_owned(), json!(path));
    obj.insert("auth_kind".to_owned(), json!(auth_kind));
    if let Some(message) = error {
        obj.insert("error".to_owned(), json!(message));
    }
}

async fn record_audit(
    state: &AdminState,
    meta: &RequestMeta,
    action: &str,
    outcome: AuditOutcome,
    metadata: Value,
) -> Result<(), ApiError> {
    state
        .audit
        .record_mutation(
            action,
            Some(meta.actor.id.as_str()),
            meta.peer_ip.as_deref(),
            meta.trace.as_ref(),
            outcome,
            metadata,
        )
        .await
        .map_err(VaelwayError::from)?;
    Ok(())
}

fn text_response(content_type: &'static str, body: String) -> axum::response::Response {
    let mut response = (StatusCode::OK, body).into_response();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    response
}
