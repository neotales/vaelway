//! Conditional per-resource config operations. All mutations use the runtime apply path.

use super::{
    AdminState, ApiError, Arc, Extension, HeaderMap, HeaderValue, IntoResponse, Json, Path,
    RequestMeta, Serialize, State, StatusCode, VaelwayError, Value, finish_mutation, header, json,
    validate_and_apply,
};
use sha2::{Digest, Sha256};
use vaelway_core::config::{HttpRouteConfig, ServiceConfig, TcpServiceConfig};
use vaelway_core::traits::CertImportRequest;

fn etag(value: &Value) -> String {
    use std::fmt::Write;
    let mut tag = String::from("\"");
    for byte in Sha256::digest(value.to_string().as_bytes()) {
        write!(tag, "{byte:02x}").expect("string write");
    }
    tag.push('"');
    tag
}

pub(super) fn with_etag(
    mut response: axum::response::Response,
    value: &Value,
) -> axum::response::Response {
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag(value)).expect("hex etag"),
    );
    response
}

pub(super) fn conditional_get(value: &Value, headers: &HeaderMap) -> axum::response::Response {
    let tag = etag(value);
    let unchanged = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| {
            h.split(',')
                .any(|s| s.trim() == "*" || s.trim().trim_start_matches("W/") == tag)
        });
    let response = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        Json(value.clone()).into_response()
    };
    with_etag(response, value)
}

pub(super) fn check_match(headers: &HeaderMap, current: Option<&Value>) -> Result<(), ApiError> {
    if let Some(raw) = headers.get(header::IF_MATCH) {
        let matches = raw.to_str().is_ok_and(|raw| {
            current.is_some_and(|value| {
                raw.split(',')
                    .any(|s| s.trim() == "*" || s.trim() == etag(value))
            })
        });
        if !matches {
            return Err(ApiError::Http {
                status: StatusCode::PRECONDITION_FAILED,
                code: "precondition_failed",
                message: "If-Match does not match current resource".into(),
            });
        }
    }
    Ok(())
}

fn to_value(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value).map_err(|e| VaelwayError::Internal(e.to_string()).into())
}

macro_rules! resource {
    ($get:ident, $put:ident, $delete:ident, $field:ident, $ty:ty, $collection:literal) => {
        pub(super) async fn $get(State(state): State<Arc<AdminState>>, Extension(meta): Extension<RequestMeta>, Path(name): Path<String>, headers: HeaderMap) -> Result<axum::response::Response, ApiError> {
            let config = state.runtime.current_config().await;
            let result = config.$field.get(&name).ok_or_else(|| ApiError::not_found("resource not found")).and_then(to_value);
            let path = format!("/api/v1/{}/{}", $collection, name);
            let Json(value) = finish_mutation(&state, &meta, concat!("admin.", $collection, ".get"), "GET", &path, json!({"name": name}), result).await?;
            Ok(conditional_get(&value, &headers))
        }

        pub(super) async fn $put(State(state): State<Arc<AdminState>>, Extension(meta): Extension<RequestMeta>, Path(name): Path<String>, headers: HeaderMap, body: Result<Json<$ty>, axum::extract::rejection::JsonRejection>) -> Result<axum::response::Response, ApiError> {
            let _guard = state.config_mutation.lock().await;
            let path = format!("/api/v1/{}/{}", $collection, name);
            let result = async {
                let Json(body) = body.map_err(|e| ApiError::bad_request(e.body_text()))?;
                let mut config = state.runtime.current_config().await;
                let current = config.$field.get(&name).map(to_value).transpose()?;
                check_match(&headers, current.as_ref())?;
                config.$field.insert(name.clone(), body);
                let revision = validate_and_apply(&state, &meta, "upsert resource via admin API", config).await?;
                let updated = state.runtime.current_config().await;
                let resource = updated.$field.get(&name).ok_or_else(|| ApiError::not_found("resource removed during apply"))?;
                let value = to_value(resource)?;
                Ok(json!({ "resource": value, "revision_id": revision["revision_id"] }))
            }.await;
            let Json(value) = finish_mutation(&state, &meta, concat!("admin.", $collection, ".put"), "PUT", &path, json!({"name": name}), result).await?;
            Ok(with_etag(Json(value.clone()).into_response(), &value["resource"]))
        }

        pub(super) async fn $delete(State(state): State<Arc<AdminState>>, Extension(meta): Extension<RequestMeta>, Path(name): Path<String>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
            let _guard = state.config_mutation.lock().await;
            let path = format!("/api/v1/{}/{}", $collection, name);
            let result = async {
                let mut config = state.runtime.current_config().await;
                let current = config.$field.get(&name).ok_or_else(|| ApiError::not_found("resource not found"))?;
                check_match(&headers, Some(&to_value(current)?))?;
                if $collection == "services" && config.routes.values().any(|route| route.service == name) {
                    return Err(VaelwayError::Conflict("service is still referenced by a route".into()).into());
                }
                config.$field.remove(&name);
                let revision = validate_and_apply(&state, &meta, "delete resource via admin API", config).await?;
                Ok(json!({ "deleted": true, "revision_id": revision["revision_id"] }))
            }.await;
            finish_mutation(&state, &meta, concat!("admin.", $collection, ".delete"), "DELETE", &path, json!({"name": name}), result).await
        }
    };
}

resource!(
    get_route,
    put_route,
    delete_route,
    routes,
    HttpRouteConfig,
    "routes"
);
resource!(
    get_service,
    put_service,
    delete_service,
    services,
    ServiceConfig,
    "services"
);
resource!(
    get_tcp_service,
    put_tcp_service,
    delete_tcp_service,
    tcp_services,
    TcpServiceConfig,
    "tcp-services"
);

pub(super) async fn import_cert(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    body: Result<Json<CertImportRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<axum::response::Response, ApiError> {
    let result = async {
        let Json(body) = body.map_err(|e| ApiError::bad_request(e.body_text()))?;
        state
            .acme
            .import_certificate(body)
            .await
            .map_err(|error| match error {
                VaelwayError::Config(_) | VaelwayError::Tls(_) => ApiError::bad_request(
                    "invalid certificate chain, private key, or certificate identifier",
                ),
                other => other.into(),
            })
    }
    .await;
    let value = finish_mutation(
        &state,
        &meta,
        "admin.certs.import",
        "POST",
        "/api/v1/certs/import",
        json!({}),
        result,
    )
    .await?;
    Ok((StatusCode::CREATED, value).into_response())
}

pub(super) async fn delete_cert(
    State(state): State<Arc<AdminState>>,
    Extension(meta): Extension<RequestMeta>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let result = async {
        if !state.acme.delete_certificate(&id).await? {
            return Err(ApiError::not_found("certificate not found"));
        }
        Ok(json!({"deleted": true}))
    }
    .await;
    finish_mutation(
        &state,
        &meta,
        "admin.certs.delete",
        "DELETE",
        &format!("/api/v1/certs/{id}"),
        json!({"id": id}),
        result,
    )
    .await
}
