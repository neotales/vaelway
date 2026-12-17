//! Deterministic `OpenAPI` 3.1.0 document for the admin API.

use serde_json::{Map, Value, json};
use vaelway_core::schema::vaelway_config_json_schema;

use crate::VERSION;

/// Every path documented by [`build_openapi_spec`].
pub const DOCUMENTED_PATHS: &[&str] = &[
    "/api/v1/auth/me",
    "/api/v1/auth/login",
    "/api/v1/auth/logout",
    "/api/v1/auth/oidc/login",
    "/api/v1/auth/oidc/callback",
    "/healthz",
    "/readyz",
    "/metrics",
    "/api/v1/openapi.json",
    "/api/v1/schema/config",
    "/api/v1/status",
    "/api/v1/metrics/summary",
    "/api/v1/config",
    "/api/v1/config/reload",
    "/api/v1/routes",
    "/api/v1/routes/{name}",
    "/api/v1/services/{name}",
    "/api/v1/tcp-services/{name}",
    "/api/v1/certs/import",
    "/api/v1/certs/{id}",
    "/api/v1/services",
    "/api/v1/tcp-services",
    "/api/v1/ip-lists",
    "/api/v1/ip-lists/{name}/entries",
    "/api/v1/ip-lists/{name}/entries/{cidr}",
    "/api/v1/ip-lists/{name}/refresh",
    "/api/v1/deployments",
    "/api/v1/deployments/{service}/stage",
    "/api/v1/deployments/{service}/shift",
    "/api/v1/deployments/{service}/promote",
    "/api/v1/deployments/{service}/rollback",
    "/api/v1/revisions",
    "/api/v1/revisions/{revision_id}/rollback",
    "/api/v1/certs",
    "/api/v1/certs/issue",
    "/api/v1/certs/renew",
    "/api/v1/certs/self-signed",
    "/api/v1/audit",
];

/// Builds the admin `OpenAPI` 3.1.0 document.
///
/// Key order is insertion order. `serde_json` is built with `preserve_order`, so repeated calls
/// produce identical JSON.
#[must_use]
pub fn build_openapi_spec() -> Value {
    let mut paths = Map::new();
    insert_probe_paths(&mut paths);
    insert_read_paths(&mut paths);
    insert_config_paths(&mut paths);
    insert_deployment_paths(&mut paths);
    insert_cert_and_audit_paths(&mut paths);
    insert_ip_list_paths(&mut paths);
    insert_resource_paths(&mut paths);
    insert_auth_paths(&mut paths);

    json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "Vaelway Admin API",
            "version": VERSION,
            "summary": "Control-plane REST API for Vaelway.",
            "description": "Admin REST API for status, configuration, Blue/Green deployments, certificates, and tamper-evident audit."
        },
        "servers": [{ "url": "/" }],
        "tags": [
            { "name": "auth" },
            { "name": "health" },
            { "name": "status" },
            { "name": "config" },
            { "name": "deployments" },
            { "name": "certificates" },
            { "name": "ip_lists" },
            { "name": "audit" }
        ],
        "paths": paths,
        "components": components(),
        "security": [
            { "bearerAuth": [] },
            { "apiKeyAuth": [] },
            { "sessionAuth": [] }
        ]
    })
}

fn insert_auth_paths(paths: &mut Map<String, Value>) {
    let actor = json!({"type": "object", "required": ["id", "auth_kind"], "properties": {
        "id": {"type": "string"}, "auth_kind": {"type": "string"}
    }});
    let mut me = public_op(
        "authMe",
        "Discover authentication methods and current identity.",
        ok_json(
            "Current identity (null when unauthenticated).",
            json!({"type": "object", "required": ["authenticated", "actor", "methods"], "properties": {
                "authenticated": {"type": "boolean"}, "actor": {"oneOf": [actor, {"type": "null"}]},
                "oidc": {"type": "boolean"},
                "methods": {"type": "object", "properties": {
                    "password": {"type": "boolean"}, "bearer": {"type": "boolean"}, "jwt": {"type": "boolean"},
                    "oidc": {"type": "boolean"},
                    "trusted_proxy": {"type": "boolean"}, "no_auth": {"type": "boolean"}
                }}
            }}),
        ),
    );
    me["description"] = json!(
        "Public discovery; optional bearer, cookie, or trusted-proxy credentials are evaluated without returning 401."
    );
    me["tags"] = json!(["auth"]);
    paths.insert("/api/v1/auth/me".into(), json!({"get": me}));
    let mut login = public_op(
        "authLogin",
        "Sign in with an Argon2id local account.",
        ok_json(
            "Session created; HttpOnly SameSite=Strict cookie returned.",
            json!({"type": "object", "required": ["ok", "actor", "expires_at"], "properties": {
                "ok": {"const": true}, "actor": actor, "expires_at": {"type": "string", "format": "date-time"}
            }}),
        ),
    );
    login["requestBody"] = json!({"required": true, "content": {"application/json": {"schema": {
        "type": "object", "required": ["username", "password"], "properties": {
            "username": {"type": "string"}, "password": {"type": "string", "format": "password", "writeOnly": true}
        }
    }}}});
    login["responses"]["200"]["headers"] = json!({"Set-Cookie": {"description": "vaelway_session; Secure on HTTPS or trusted HTTPS forwarding.", "schema": {"type": "string"}}});
    login["responses"]["401"] = error_response("Invalid credentials.");
    login["responses"]["404"] = error_response("Password authentication is not configured.");
    login["responses"]["429"] = error_response("Per-peer login attempt limit exceeded.");
    login["responses"]["429"]["headers"] = json!({"Retry-After": {"schema": {"type": "integer"}, "description": "Retry after 60 seconds."}});
    login["tags"] = json!(["auth"]);
    paths.insert("/api/v1/auth/login".into(), json!({"post": login}));
    let mut logout = public_op(
        "authLogout",
        "Revoke the current session and clear its cookie.",
        ok_json(
            "Logged out.",
            json!({"type": "object", "properties": {"ok": {"const": true}}}),
        ),
    );
    logout["description"] = json!(
        "Valid session cookies require a non-empty X-Vaelway-Requested-With header. Sec-Fetch-Site, when supplied, must be same-origin or none. The same CSRF rule applies to cookie- and trusted-proxy-authenticated mutations."
    );
    logout["parameters"] =
        json!([{"name": "X-Vaelway-Requested-With", "in": "header", "schema": {"type": "string"}}]);
    logout["responses"]["403"] = error_response("Missing or invalid CSRF headers.");
    logout["responses"]["503"] =
        error_response("Revocation capacity exhausted; session was not cleared.");
    logout["responses"]["200"]["headers"] = json!({"Set-Cookie": {"schema": {"type": "string"}, "description": "Clears vaelway_session."}});
    logout["tags"] = json!(["auth"]);
    paths.insert("/api/v1/auth/logout".into(), json!({"post": logout}));
    let mut oidc_login = public_op(
        "authOidcLogin",
        "Start OIDC Authorization Code + PKCE login; redirects to the IdP authorization endpoint.",
        json!({"302": {"description": "Redirect to IdP authorization endpoint; sets tx cookie.", "headers": {"Set-Cookie": {"description": "OIDC transaction cookie.", "schema": {"type": "string"}}, "Location": {"description": "IdP authorization URL.", "schema": {"type": "string"}}}}}),
    );
    oidc_login["responses"]["404"] = error_response("OIDC is not configured.");
    oidc_login["responses"]["503"] = error_response("Identity provider unavailable.");
    oidc_login["tags"] = json!(["auth"]);
    paths.insert("/api/v1/auth/oidc/login".into(), json!({"get": oidc_login}));
    let mut oidc_callback = public_op(
        "authOidcCallback",
        "OIDC callback: verify PKCE/state/nonce, issue vaelway_session cookie, redirect to /ui.",
        json!({"302": {"description": "Redirect to /ui with vaelway_session cookie.", "headers": {"Set-Cookie": {"description": "vaelway_session; clears tx cookie.", "schema": {"type": "string"}}, "Location": {"description": "Dashboard path.", "schema": {"type": "string"}}}}}),
    );
    oidc_callback["parameters"] = json!([
        {"name": "code", "in": "query", "required": true, "schema": {"type": "string"}},
        {"name": "state", "in": "query", "required": true, "schema": {"type": "string"}}
    ]);
    oidc_callback["responses"]["401"] = error_response("Invalid OIDC callback.");
    oidc_callback["responses"]["403"] = error_response("Missing required group.");
    oidc_callback["responses"]["404"] = error_response("OIDC is not configured.");
    oidc_callback["responses"]["503"] = error_response("Identity provider unavailable.");
    oidc_callback["tags"] = json!(["auth"]);
    paths.insert(
        "/api/v1/auth/oidc/callback".into(),
        json!({"get": oidc_callback}),
    );
}

fn insert_resource_paths(paths: &mut Map<String, Value>) {
    let etag =
        json!({"description": "Strong representation validator.", "schema": {"type": "string"}});
    let conditional = |name: &str| json!({"name": name, "in": "header", "required": false, "schema": {"type": "string"}});
    for (collection, schema) in [
        ("routes", "HttpRouteConfig"),
        ("services", "ServiceConfig"),
        ("tcp-services", "TcpServiceConfig"),
    ] {
        let resource = json!({"$ref": format!("#/components/schemas/{schema}")});
        let result = json!({"type": "object", "required": ["resource", "revision_id"], "properties": {"resource": resource, "revision_id": {"type": "string"}}});
        let mut get = secured_op(
            &format!("get-{collection}"),
            "Read a resource.",
            ok_json("Resource.", resource.clone()),
        );
        get["parameters"] = json!([conditional("If-None-Match")]);
        get["responses"]["200"]["headers"] = json!({"ETag": etag});
        get["responses"]["304"] = json!({"description": "Unchanged.", "headers": {"ETag": etag}});
        get["responses"]["404"] = error_response("Resource not found.");
        let mut put = mutation_op(
            &format!("put-{collection}"),
            "Validate merged configuration and upsert a resource.",
            resource,
            result,
        );
        put["parameters"] = json!([conditional("If-Match")]);
        put["responses"]["200"]["headers"] = json!({"ETag": etag});
        put["responses"]["412"] = error_response("Stale or missing resource validator.");
        let mut delete = secured_op(
            &format!("delete-{collection}"),
            "Delete a resource; referenced services cannot be deleted.",
            ok_json(
                "Deleted.",
                json!({"type": "object", "required": ["deleted", "revision_id"], "properties": {"deleted": {"const": true}, "revision_id": {"type": "string"}}}),
            ),
        );
        delete["parameters"] = json!([conditional("If-Match")]);
        delete["responses"]["404"] = error_response("Resource not found.");
        delete["responses"]["409"] = error_response("Service is referenced.");
        delete["responses"]["412"] = error_response("Stale resource validator.");
        paths.insert(format!("/api/v1/{collection}/{{name}}"), json!({
            "parameters": [{"name": "name", "in": "path", "required": true, "schema": {"type": "string"}}],
            "get": get, "put": put, "delete": delete
        }));
    }
    paths["/api/v1/config"]["get"]["parameters"] = json!([conditional("If-None-Match")]);
    paths["/api/v1/config"]["get"]["responses"]["200"]["headers"] = json!({"ETag": etag});
    paths["/api/v1/config"]["get"]["responses"]["304"] =
        json!({"description": "Unchanged.", "headers": {"ETag": etag}});
    paths["/api/v1/config"]["put"]["parameters"] = json!([conditional("If-Match")]);
    paths["/api/v1/config"]["put"]["responses"]["200"]["headers"] = json!({"ETag": etag});
    paths["/api/v1/config"]["put"]["responses"]["412"] =
        error_response("Stale configuration validator.");
    let mut import = mutation_op(
        "importCertificate",
        "Validate and atomically persist a matching PEM certificate/key; synchronize the resolver.",
        json!({"$ref": "#/components/schemas/CertImportRequest"}),
        json!({"$ref": "#/components/schemas/CertMetadata"}),
    );
    import["responses"]
        .as_object_mut()
        .expect("responses")
        .remove("200");
    import["responses"]["201"] = response_object(
        "Imported certificate metadata.",
        json!({"$ref": "#/components/schemas/CertMetadata"}),
    );
    paths.insert("/api/v1/certs/import".into(), json!({"post": import}));
    let mut delete = secured_op(
        "deleteCertificate",
        "Delete certificate and synchronize the resolver.",
        ok_json(
            "Deleted.",
            json!({"type": "object", "properties": {"deleted": {"const": true}}}),
        ),
    );
    delete["parameters"] =
        json!([{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]);
    delete["responses"]["404"] = error_response("Certificate not found.");
    paths.insert("/api/v1/certs/{id}".into(), json!({"delete": delete}));
}

fn insert_probe_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/healthz".to_owned(),
        json!({
            "get": public_op("healthz", "Liveness probe.", ok_status("Service is alive.", json!({"type": "object", "properties": {"status": {"const": "ok"}}})))
        }),
    );
    paths.insert(
        "/readyz".to_owned(),
        json!({
            "get": public_op("readyz", "Readiness probe.", json!({
                "200": response_object("Service is ready.", json!({"type": "object", "properties": {"status": {"const": "ready"}}})),
                "503": response_object("Service is not ready.", json!({"type": "object", "properties": {"status": {"const": "not_ready"}}}))
            }))
        }),
    );
    paths.insert(
        "/metrics".to_owned(),
        json!({
            "get": {
                "operationId": "metrics",
                "tags": ["status"],
                "summary": "Prometheus 0.0.4 text exposition.",
                "description": "Mounted at admin.metrics_path when Prometheus is enabled. Requires configured credentials, including on loopback.",
                "security": security(),
                "responses": {
                    "200": {
                        "description": "Prometheus text exposition.",
                        "content": {
                            "text/plain": {
                                "schema": { "type": "string" }
                            }
                        }
                    }
                }
            }
        }),
    );
}

fn insert_read_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/openapi.json".to_owned(),
        json!({ "get": secured_op("openapi", "OpenAPI 3.1 document.", ok_json("OpenAPI document.", json!({"type": "object"}))) }),
    );
    paths.insert(
        "/api/v1/schema/config".to_owned(),
        json!({ "get": secured_op("configSchema", "JSON Schema 2020-12 for VaelwayConfig.", ok_json("Config schema.", json!({"type": "object", "additionalProperties": true}))) }),
    );
    paths.insert(
        "/api/v1/status".to_owned(),
        json!({ "get": secured_op("status", "Proxy runtime status, provider health, uptime, and version.", ok_json("Runtime status.", json!({"$ref": "#/components/schemas/StatusResponse"}))) }),
    );
    paths.insert(
        "/api/v1/metrics/summary".to_owned(),
        json!({ "get": secured_op("metricsSummary", "Structured metrics summary.", ok_json("Metrics summary.", json!({"$ref": "#/components/schemas/MetricsSummary"}))) }),
    );
    paths.insert(
        "/api/v1/routes".to_owned(),
        json!({ "get": secured_op("listRoutes", "Active HTTP routes.", ok_json("Route list.", json!({"type": "array", "items": {"$ref": "#/components/schemas/RouteView"}}))) }),
    );
    paths.insert(
        "/api/v1/services".to_owned(),
        json!({ "get": secured_op("listServices", "Services and upstream health.", ok_json("Service health.", json!({"$ref": "#/components/schemas/ServicesResponse"}))) }),
    );
    paths.insert(
        "/api/v1/tcp-services".to_owned(),
        json!({ "get": secured_op("listTcpServices", "Configured L4 TCP and database services.", ok_json("TCP services.", json!({"type": "array", "items": {"type": "object"}}))) }),
    );
    paths.insert(
        "/api/v1/deployments".to_owned(),
        json!({ "get": secured_op("listDeployments", "Blue/Green slots, weights, and watch windows.", ok_json("Deployments.", json!({"type": "array", "items": {"$ref": "#/components/schemas/ServiceDeploymentView"}}))) }),
    );
    paths.insert(
        "/api/v1/revisions".to_owned(),
        json!({
            "get": {
                "operationId": "listRevisions",
                "tags": ["deployments"],
                "summary": "Immutable revision history.",
                "security": security(),
                "parameters": [
                    { "name": "limit", "in": "query", "schema": { "type": "integer", "minimum": 1 } },
                    { "name": "service", "in": "query", "schema": { "type": "string" } }
                ],
                "responses": ok_only("Revision list.", json!({"type": "array", "items": {"$ref": "#/components/schemas/RevisionRecord"}}))
            }
        }),
    );
    paths.insert(
        "/api/v1/certs".to_owned(),
        json!({ "get": secured_op("listCerts", "Certificates with days remaining.", ok_json("Certificate list.", json!({"type": "array", "items": {"$ref": "#/components/schemas/CertView"}}))) }),
    );
    paths.insert(
        "/api/v1/audit".to_owned(),
        json!({
            "get": {
                "operationId": "queryAudit",
                "tags": ["audit"],
                "summary": "Query tamper-evident audit events.",
                "security": security(),
                "parameters": [
                    { "name": "limit", "in": "query", "schema": { "type": "integer", "minimum": 1, "maximum": 1000 } },
                    { "name": "cursor", "in": "query", "schema": { "type": "string" }, "description": "Opaque offset cursor." },
                    { "name": "name_prefix", "in": "query", "schema": { "type": "string" } },
                    { "name": "outcome", "in": "query", "schema": { "type": "string", "enum": ["ok", "denied", "error"] } }
                ],
                "responses": ok_only("Audit page.", json!({"$ref": "#/components/schemas/AuditQueryResponse"}))
            }
        }),
    );
}

fn insert_config_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/config".to_owned(),
        json!({
            "get": secured_op("getConfig", "Current config with secrets masked.", ok_json("Redacted config.", json!({"$ref": "#/components/schemas/VaelwayConfig"}))),
            "put": mutation_op(
                "putConfig",
                "Validate and apply a configuration document.",
                json!({"$ref": "#/components/schemas/VaelwayConfig"}),
                json!({"$ref": "#/components/schemas/MutationResult"})
            )
        }),
    );
    paths.insert(
        "/api/v1/config/reload".to_owned(),
        json!({
            "post": mutation_op(
                "reloadConfig",
                "Trigger an immediate file and conf.d reload.",
                json!({"$ref": "#/components/schemas/ReasonBody"}),
                json!({"$ref": "#/components/schemas/RevisionIdResult"})
            )
        }),
    );
}

fn insert_deployment_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/deployments/{service}/stage".to_owned(),
        json!({
            "post": path_mutation(
                "stageSlot",
                "Stage upstreams into a slot at weight 0.",
                "service",
                json!({"$ref": "#/components/schemas/StageSlotRequest"}),
                json!({"$ref": "#/components/schemas/RevisionRecord"})
            )
        }),
    );
    paths.insert(
        "/api/v1/deployments/{service}/shift".to_owned(),
        json!({
            "post": path_mutation(
                "shiftWeights",
                "Shift slot weights. HealthGateFailed is HTTP 409.",
                "service",
                json!({"$ref": "#/components/schemas/ShiftWeightsRequest"}),
                json!({"$ref": "#/components/schemas/RevisionRecord"})
            )
        }),
    );
    paths.insert(
        "/api/v1/deployments/{service}/promote".to_owned(),
        json!({
            "post": path_mutation(
                "promoteSlot",
                "Promote a slot to weight 100. HealthGateFailed is HTTP 409.",
                "service",
                json!({"$ref": "#/components/schemas/PromoteSlotRequest"}),
                json!({"$ref": "#/components/schemas/RevisionRecord"})
            )
        }),
    );
    paths.insert(
        "/api/v1/deployments/{service}/rollback".to_owned(),
        json!({
            "post": path_mutation(
                "rollbackService",
                "Roll a service back to previous stable weights or a revision.",
                "service",
                json!({"$ref": "#/components/schemas/RollbackRequest"}),
                json!({"$ref": "#/components/schemas/RevisionRecord"})
            )
        }),
    );
    paths.insert(
        "/api/v1/revisions/{revision_id}/rollback".to_owned(),
        json!({
            "post": path_mutation(
                "rollbackRevision",
                "Roll the whole proxy configuration back to a revision.",
                "revision_id",
                json!({"$ref": "#/components/schemas/RollbackRequest"}),
                json!({"$ref": "#/components/schemas/RevisionIdResult"})
            )
        }),
    );
}

fn insert_cert_and_audit_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/certs/issue".to_owned(),
        json!({
            "post": mutation_op(
                "issueCerts",
                "Trigger ACME issuance for a domain list.",
                json!({"$ref": "#/components/schemas/CertIssueRequest"}),
                json!({"type": "array", "items": {"$ref": "#/components/schemas/CertView"}})
            )
        }),
    );
    paths.insert(
        "/api/v1/certs/renew".to_owned(),
        json!({
            "post": mutation_op(
                "renewCerts",
                "Renew certificates that are due, or all certificates when force is true.",
                json!({"$ref": "#/components/schemas/CertRenewRequest"}),
                json!({"type": "array", "items": {"$ref": "#/components/schemas/CertView"}})
            )
        }),
    );
    paths.insert(
        "/api/v1/certs/self-signed".to_owned(),
        json!({
            "post": mutation_op(
                "selfSignedCert",
                "Generate a local self-signed or Dev CA certificate.",
                json!({"$ref": "#/components/schemas/CertSelfSignedRequest"}),
                json!({"$ref": "#/components/schemas/CertView"})
            )
        }),
    );
}

fn insert_ip_list_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/ip-lists".to_owned(),
        json!({
            "get": {
                "operationId": "listIpLists",
                "tags": ["ip_lists"],
                "summary": "List configured named IP lists and sync status.",
                "security": security(),
                "responses": ok_only("IP list status summaries.", json!({"type": "array", "items": {"$ref": "#/components/schemas/IpListStatus"}}))
            }
        }),
    );
    paths.insert(
        "/api/v1/ip-lists/{name}/entries".to_owned(),
        json!({
            "get": {
                "operationId": "listIpListEntries",
                "tags": ["ip_lists"],
                "summary": "Inspect paginated active entries in a named IP list.",
                "security": security(),
                "parameters": [
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "offset", "in": "query", "schema": { "type": "integer", "minimum": 0, "default": 0 } },
                    { "name": "limit", "in": "query", "schema": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 } }
                ],
                "responses": ok_only("Paginated IP list entries.", json!({"$ref": "#/components/schemas/IpListEntriesResponse"}))
            },
            "post": {
                "operationId": "addIpListEntry",
                "tags": ["ip_lists"],
                "summary": "Add or replace a dynamic ban entry in an api IP list.",
                "security": security(),
                "parameters": [
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": { "schema": { "$ref": "#/components/schemas/IpListBanRequest" } }
                    }
                },
                "responses": with_errors(json!({
                    "201": response_object("Entry created.", json!({"$ref": "#/components/schemas/ApiIpEntry"}))
                }))
            },
            "delete": {
                "operationId": "deleteIpListEntry",
                "tags": ["ip_lists"],
                "summary": "Remove an entry from an api IP list.",
                "security": security(),
                "parameters": [
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "cidr", "in": "query", "required": true, "schema": { "type": "string" } }
                ],
                "responses": ok_only("Entry removed.", json!({"$ref": "#/components/schemas/IpListUnbanResult"}))
            }
        }),
    );
    paths.insert(
        "/api/v1/ip-lists/{name}/refresh".to_owned(),
        json!({
            "post": {
                "operationId": "refreshIpList",
                "tags": ["ip_lists"],
                "summary": "Trigger an immediate refresh of a file or http IP list.",
                "security": security(),
                "parameters": [
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }
                ],
                "responses": ok_only("Updated IP list status.", json!({"$ref": "#/components/schemas/IpListStatus"}))
            }
        }),
    );
    paths.insert(
        "/api/v1/ip-lists/{name}/entries/{cidr}".to_owned(),
        json!({
            "delete": {
                "operationId": "deleteIpListEntryByPath",
                "tags": ["ip_lists"],
                "summary": "Remove an API ban by CIDR path.",
                "description": "Accepts a raw CIDR suffix or a URL-encoded CIDR segment. Prefer DELETE /api/v1/ip-lists/{name}/entries?cidr=... to avoid encoded slash handling by intermediaries.",
                "security": security(),
                "parameters": [
                    { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } },
                    { "name": "cidr", "in": "path", "required": true, "schema": { "type": "string" } }
                ],
                "responses": ok_only("Entry removed.", json!({"$ref": "#/components/schemas/IpListUnbanResult"}))
            }
        }),
    );
}

fn components() -> Value {
    let mut schemas = schema_objects();
    let mut config = vaelway_config_json_schema();
    rewrite_config_refs(&mut config);
    if let Some(defs) = config.get("$defs").and_then(Value::as_object) {
        schemas.extend(
            defs.iter()
                .map(|(name, schema)| (name.clone(), schema.clone())),
        );
    }
    if let Some(object) = config.as_object_mut() {
        // Embedded references resolve against the OpenAPI document, not the standalone schema URI.
        object.remove("$id");
        object.remove("$defs");
    }
    let mut service = schemas["ServiceConfig"].clone();
    service["properties"]["name"] = json!({"type": "string"});
    schemas.insert("ServiceView".into(), service);
    schemas.extend(health_schemas());
    schemas.insert("VaelwayConfig".to_owned(), config);
    json!({
        "securitySchemes": {
            "sessionAuth": {
                "type": "apiKey", "in": "cookie", "name": "vaelway_session",
                "description": "Signed session. Mutations require X-Vaelway-Requested-With and same-origin Sec-Fetch-Site when present."
            },
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
                "description": "Static bearer token or Ed25519 JWT in the Authorization header."
            },
            "apiKeyAuth": {
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
                "description": "Static API key equivalent to a bearer token."
            }
        },
        "schemas": schemas
    })
}

fn rewrite_config_refs(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get_mut("$ref") {
                *reference = reference.replace("#/$defs/", "#/components/schemas/");
            }
            for value in map.values_mut() {
                rewrite_config_refs(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_config_refs(item);
            }
        }
        _ => {}
    }
}

fn health_schemas() -> Map<String, Value> {
    serde_json::from_value(json!({
        "ListenerStatus": {
            "type":"object", "properties": {
                "name":{"type":"string"}, "bind":{"type":"string"}, "protocol":{"type":"string"},
                "tls":{"type":"boolean"}, "active_connections":{"type":"integer"}, "listening":{"type":"boolean"}
            }
        },
        "ProviderHealth": {
            "type":"object", "properties": {
                "name":{"type":"string"}, "healthy":{"type":"boolean"}, "degraded":{"type":"boolean"},
                "message":{"type":["string","null"]}, "last_sync":{"type":["string","null"],"format":"date-time"}
            }
        },
        "UpstreamHealthReport": {
            "type":"object", "properties": {
                "address":{"type":"string"}, "healthy":{"type":"boolean"}, "active_connections":{"type":"integer"},
                "consecutive_failures":{"type":"integer"}, "circuit_state":{"type":"string"},
                "last_error":{"type":["string","null"]}, "last_checked":{"type":["string","null"],"format":"date-time"}
            }
        },
        "SlotStatusReport": {
            "type":"object", "properties": {
                "name":{"type":"string"}, "weight":{"type":"integer"}, "generation":{"type":"integer"},
                "upstreams":{"type":"array","items":{"$ref":"#/components/schemas/UpstreamHealthReport"}}
            }
        },
        "ServiceHealthReport": {
            "type":"object", "properties": {
                "name":{"type":"string"}, "protocol":{"type":"string"}, "lb":{"type":"string"},
                "slots":{"type":"array","items":{"$ref":"#/components/schemas/SlotStatusReport"}}
            }
        }
    })).expect("schema map")
}

fn schema_objects() -> Map<String, Value> {
    let mut schemas = error_and_status_schemas();
    schemas.insert("CertMetadata".into(), json!({
        "type": "object", "required": ["id", "domains", "issuer", "not_before", "not_after", "serial_hex", "source", "encrypted_at_rest"],
        "properties": {
            "id": {"type": "string"}, "domains": {"type": "array", "items": {"type": "string"}},
            "issuer": {"type": "string"}, "not_before": {"type": "string", "format": "date-time"},
            "not_after": {"type": "string", "format": "date-time"}, "serial_hex": {"type": "string"},
            "source": {"type": "string"}, "encrypted_at_rest": {"type": "boolean"}
        }
    }));
    schemas.insert("CertImportRequest".into(), json!({
        "type": "object", "required": ["cert_chain_pem", "private_key_pem"],
        "properties": {"id": {"type": ["string", "null"]}, "cert_chain_pem": {"type": "string"}, "private_key_pem": {"type": "string", "writeOnly": true}}
    }));
    for (name, schema) in deployment_and_cert_schemas() {
        schemas.insert(name, schema);
    }
    schemas
}

#[allow(clippy::too_many_lines)]
fn error_and_status_schemas() -> Map<String, Value> {
    let mut schemas = Map::new();
    schemas.insert(
        "ErrorEnvelope".to_owned(),
        json!({
            "type": "object",
            "required": ["error"],
            "properties": {
                "error": { "$ref": "#/components/schemas/ErrorBody" }
            }
        }),
    );
    schemas.insert(
        "ErrorBody".to_owned(),
        json!({
            "type": "object",
            "required": ["code", "message"],
            "properties": {
                "code": { "type": "string" },
                "message": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        "MutationResult".to_owned(),
        json!({
            "type": "object",
            "required": ["revision_id", "status"],
            "properties": {
                "revision_id": { "type": "string" },
                "status": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        "RevisionIdResult".to_owned(),
        json!({
            "type": "object",
            "required": ["revision_id"],
            "properties": { "revision_id": { "type": "string" } }
        }),
    );
    schemas.insert(
        "ReasonBody".to_owned(),
        json!({
            "type": "object",
            "properties": { "reason": { "type": ["string", "null"] } }
        }),
    );
    schemas.insert(
        "StatusResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["provider_health", "uptime_secs", "version", "revision_id"],
            "properties": {
                "revision_id": { "type": "string" },
                "generation": { "type": "integer" },
                "uptime_secs": { "type": "integer" },
                "version": { "type": "string" },
                "started_at": { "type": "string", "format": "date-time" },
                "total_routes": { "type": "integer" },
                "total_services": { "type": "integer" },
                "total_tcp_services": { "type": "integer" },
                "provider_health": { "type": "array", "items": { "$ref": "#/components/schemas/ProviderHealth" } },
                "listeners": { "type": "array", "items": { "$ref": "#/components/schemas/ListenerStatus" } }
            }
        }),
    );
    schemas.insert(
        "MetricsSummary".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "total_requests": { "type": "integer" },
                "status_2xx": { "type": "integer" },
                "status_4xx": { "type": "integer" },
                "status_5xx": { "type": "integer" },
                "latency_p50_ms": { "type": "number" },
                "latency_p95_ms": { "type": "number" },
                "latency_p99_ms": { "type": "number" },
                "active_connections": { "type": "integer" }
            }
        }),
    );
    schemas.insert(
        "RouteView".to_owned(),
        json!({
            "type": "object",
            "required": ["name", "service"],
            "properties": {
                "name": { "type": "string" },
                "hosts": { "type": "array", "items": { "type": "string" } },
                "paths": { "type": "array", "items": { "type": "string" } },
                "methods": { "type": "array", "items": { "type": "string" } },
                "service": { "type": "string" },
                "priority": { "type": "integer" },
                "websocket": { "type": "boolean" }
            }
        }),
    );
    schemas.insert(
        "ServicesResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["services", "upstream_health"],
            "properties": {
                "services": { "type": "array", "items": { "$ref": "#/components/schemas/ServiceView" } },
                "upstream_health": { "type": "array", "items": { "$ref": "#/components/schemas/ServiceHealthReport" } }
            }
        }),
    );
    schemas.insert(
        "ServiceDeploymentView".to_owned(),
        json!({
            "type": "object",
            "required": ["service", "state", "weights", "slots"],
            "properties": {
                "service": { "type": "string" },
                "state": { "type": "string" },
                "weights": { "type": "object", "additionalProperties": { "type": "integer" } },
                "slots": { "type": "object", "additionalProperties": { "$ref": "#/components/schemas/SlotConfig" } },
                "watch": { "type": ["object", "null"] },
                "last_revision_id": { "type": ["string", "null"] }
            }
        }),
    );
    schemas
}

#[allow(clippy::too_many_lines)]
fn deployment_and_cert_schemas() -> Map<String, Value> {
    let mut schemas = Map::new();
    schemas.insert(
        "RevisionRecord".to_owned(),
        json!({
            "type": "object",
            "required": ["revision_id", "kind", "actor", "reason"],
            "properties": {
                "revision_id": { "type": "string" },
                "kind": { "type": "string" },
                "actor": { "type": "string" },
                "reason": { "type": "string" },
                "service": { "type": ["string", "null"] },
                "previous_weights": { "type": ["object", "null"] },
                "new_weights": { "type": ["object", "null"] },
                "timestamp": { "type": "string", "format": "date-time" },
                "config_snapshot": { "type": ["object", "null"] },
                "deployment_snapshot": { "type": ["object", "null"] }
            }
        }),
    );
    schemas.insert(
        "StageSlotRequest".to_owned(),
        json!({
            "type": "object",
            "required": ["slot", "upstreams"],
            "properties": {
                "slot": { "type": "string" },
                "upstreams": { "type": "array", "items": { "$ref": "#/components/schemas/UpstreamConfig" } },
                "actor": { "type": ["string", "null"], "description": "Ignored by HTTP handlers; authenticated identity is authoritative." },
                "reason": { "type": ["string", "null"] }
            }
        }),
    );
    schemas.insert("ShiftWeightsRequest".to_owned(), json!({
        "type": "object",
        "required": ["weights"],
        "properties": {
            "weights": { "type": "object", "additionalProperties": { "type": "integer", "minimum": 0, "maximum": 100 } },
            "force": { "type": "boolean", "default": false },
            "actor": { "type": ["string", "null"] },
            "reason": { "type": ["string", "null"] },
            "auto_rollback": { "anyOf": [{ "$ref": "#/components/schemas/AutoRollbackConfig" }, { "type": "null" }] }
        }
    }));
    schemas.insert(
        "PromoteSlotRequest".to_owned(),
        json!({
            "type": "object",
            "required": ["slot"],
            "properties": {
                "slot": { "type": "string" },
                "force": { "type": "boolean", "default": false },
                "actor": { "type": ["string", "null"] },
                "reason": { "type": ["string", "null"] },
                "auto_rollback": { "anyOf": [{ "$ref": "#/components/schemas/AutoRollbackConfig" }, { "type": "null" }] }
            }
        }),
    );
    schemas.insert(
        "RollbackRequest".to_owned(),
        json!({
            "type": "object",
            "properties": {
                "revision_id": { "type": ["string", "null"] },
                "actor": { "type": ["string", "null"] },
                "reason": { "type": ["string", "null"] }
            }
        }),
    );
    schemas.insert(
        "CertView".to_owned(),
        json!({
            "type": "object",
            "required": ["id", "domains", "issuer", "not_after", "source", "days_remaining"],
            "properties": {
                "id": { "type": "string" },
                "domains": { "type": "array", "items": { "type": "string" } },
                "issuer": { "type": "string" },
                "not_before": { "type": "string", "format": "date-time" },
                "not_after": { "type": "string", "format": "date-time" },
                "source": { "type": "string" },
                "days_remaining": { "type": "integer" }
            }
        }),
    );
    schemas.insert("CertIssueRequest".to_owned(), json!({
        "type": "object",
        "required": ["domains"],
        "properties": { "domains": { "type": "array", "items": { "type": "string" }, "minItems": 1 } }
    }));
    schemas.insert(
        "CertRenewRequest".to_owned(),
        json!({
            "type": "object",
            "properties": { "force": { "type": "boolean", "default": false } }
        }),
    );
    schemas.insert(
        "CertSelfSignedRequest".to_owned(),
        json!({
            "type": "object",
            "required": ["domains"],
            "properties": {
                "domains": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "days": { "type": "integer", "minimum": 1, "default": 90 }
            }
        }),
    );
    schemas.insert(
        "AuditQueryResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["chain_valid", "records"],
            "properties": {
                "total": { "type": "integer" },
                "chain_valid": { "type": "boolean" },
                "records": { "type": "array", "items": { "type": "object" } },
                "next_cursor": { "type": ["string", "null"] }
            }
        }),
    );
    schemas.insert(
        "IpListStatus".to_owned(),
        json!({
            "type": "object",
            "required": ["name", "source", "entries", "coalesced_ranges", "stale"],
            "properties": {
                "name": { "type": "string" },
                "source": { "type": "string", "enum": ["inline", "file", "http", "api"] },
                "entries": { "type": "integer" },
                "coalesced_ranges": { "type": "integer" },
                "stale": { "type": "boolean" },
                "last_checked_at": { "type": ["integer", "null"] },
                "last_updated_at": { "type": ["integer", "null"] },
                "etag": { "type": ["string", "null"] },
                "last_error": { "type": ["string", "null"] }
            }
        }),
    );
    schemas.insert(
        "ApiIpEntry".to_owned(),
        json!({
            "type": "object",
            "required": ["cidr", "added_at"],
            "properties": {
                "cidr": { "type": "string" },
                "added_at": { "type": "integer" },
                "expires_at": { "type": ["integer", "null"] },
                "reason": { "type": ["string", "null"] }
            }
        }),
    );
    schemas.insert(
        "IpListEntriesResponse".to_owned(),
        json!({
            "type": "object",
            "required": ["name", "source", "total", "offset", "limit", "entries"],
            "properties": {
                "name": { "type": "string" },
                "source": { "type": "string", "enum": ["inline", "file", "http", "api"] },
                "total": { "type": "integer" },
                "offset": { "type": "integer" },
                "limit": { "type": "integer" },
                "entries": { "type": "array", "items": { "$ref": "#/components/schemas/ApiIpEntry" } }
            }
        }),
    );
    schemas.insert(
        "IpListBanRequest".to_owned(),
        json!({
            "type": "object",
            "required": ["cidr"],
            "properties": {
                "cidr": { "type": "string" },
                "ttl": { "oneOf": [{ "$ref": "#/components/schemas/ConfigDuration" }, { "type": "null" }] },
                "reason": { "type": ["string", "null"] }
            }
        }),
    );
    schemas.insert(
        "IpListUnbanResult".to_owned(),
        json!({
            "type": "object",
            "required": ["ok", "name", "cidr"],
            "properties": {
                "ok": { "type": "boolean" },
                "name": { "type": "string" },
                "cidr": { "type": "string" }
            }
        }),
    );
    schemas
}

fn security() -> Value {
    json!([{ "bearerAuth": [] }, { "apiKeyAuth": [] }, { "sessionAuth": [] }])
}

#[allow(clippy::needless_pass_by_value)]
fn public_op(operation_id: &str, summary: &str, responses: Value) -> Value {
    json!({
        "operationId": operation_id,
        "tags": ["health"],
        "summary": summary,
        "security": [],
        "responses": responses
    })
}

fn secured_op(operation_id: &str, summary: &str, responses: Value) -> Value {
    json!({
        "operationId": operation_id,
        "tags": ["status"],
        "summary": summary,
        "security": security(),
        "responses": with_errors(responses)
    })
}

fn mutation_op(
    operation_id: &str,
    summary: &str,
    request_schema: Value,
    response_schema: Value,
) -> Value {
    json!({
        "operationId": operation_id,
        "tags": ["config"],
        "summary": summary,
        "security": security(),
        "requestBody": json_body(request_schema, operation_id),
        "responses": with_errors(ok_json("Mutation accepted.", response_schema))
    })
}

fn path_mutation(
    operation_id: &str,
    summary: &str,
    param: &str,
    request_schema: Value,
    response_schema: Value,
) -> Value {
    json!({
        "operationId": operation_id,
        "tags": ["deployments"],
        "summary": summary,
        "security": security(),
        "parameters": [{
            "name": param,
            "in": "path",
            "required": true,
            "schema": { "type": "string" }
        }],
        "requestBody": json_body(request_schema, operation_id),
        "responses": with_errors(ok_json("Mutation accepted.", response_schema))
    })
}

#[allow(clippy::needless_pass_by_value)]
fn json_body(schema: Value, operation_id: &str) -> Value {
    json!({
        "required": !matches!(operation_id, "reloadConfig" | "rollbackRevision" | "renewCerts"),
        "content": {
            "application/json": { "schema": schema }
        }
    })
}

#[allow(clippy::needless_pass_by_value)]
fn ok_json(description: &str, schema: Value) -> Value {
    json!({ "200": response_object(description, schema) })
}

#[allow(clippy::needless_pass_by_value)]
fn response_object(description: &str, schema: Value) -> Value {
    json!({ "description": description, "content": { "application/json": { "schema": schema } } })
}

fn ok_status(description: &str, schema: Value) -> Value {
    ok_json(description, schema)
}

fn ok_only(description: &str, schema: Value) -> Value {
    with_errors(ok_json(description, schema))
}

fn with_errors(mut responses: Value) -> Value {
    if let Some(obj) = responses.as_object_mut() {
        obj.insert(
            "400".to_owned(),
            error_response("Validation or config error."),
        );
        obj.insert("401".to_owned(), error_response("Authentication required."));
        obj.insert(
            "403".to_owned(),
            error_response("Authenticated but forbidden."),
        );
        obj.insert("404".to_owned(), error_response("Resource not found."));
        obj.insert(
            "409".to_owned(),
            error_response("Conflict or health gate failure."),
        );
        obj.insert("500".to_owned(), error_response("Internal error."));
    }
    responses
}

fn error_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{DOCUMENTED_PATHS, build_openapi_spec};

    #[test]
    fn spec_is_openapi_31_and_lists_every_path() {
        let spec = build_openapi_spec();
        assert_eq!(spec["openapi"], "3.1.0");
        assert!(spec["components"]["securitySchemes"]["bearerAuth"].is_object());
        assert!(spec["components"]["securitySchemes"]["apiKeyAuth"].is_object());
        assert!(spec["components"]["schemas"]["VaelwayConfig"].is_object());
        let paths = spec["paths"].as_object().expect("paths object");
        for path in DOCUMENTED_PATHS {
            assert!(paths.contains_key(*path), "missing OpenAPI path {path}");
        }
    }

    #[test]
    fn every_embedded_schema_reference_resolves_and_nullable_requests_match_wire_dtos() {
        fn walk(value: &serde_json::Value, spec: &serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(reference) = map.get("$ref").and_then(serde_json::Value::as_str) {
                        assert!(
                            spec.pointer(reference.strip_prefix('#').unwrap()).is_some(),
                            "{reference}"
                        );
                    }
                    for value in map.values() {
                        walk(value, spec);
                    }
                }
                serde_json::Value::Array(items) => {
                    for value in items {
                        walk(value, spec);
                    }
                }
                _ => {}
            }
        }
        let spec = build_openapi_spec();
        walk(&spec, &spec);
        for schema in [
            "StageSlotRequest",
            "ShiftWeightsRequest",
            "PromoteSlotRequest",
            "RollbackRequest",
        ] {
            let properties = &spec["components"]["schemas"][schema]["properties"];
            assert_eq!(
                properties["actor"]["type"],
                serde_json::json!(["string", "null"])
            );
            assert_eq!(
                properties["reason"]["type"],
                serde_json::json!(["string", "null"])
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["CertView"]["properties"]["not_after"]["format"],
            "date-time"
        );
    }
}
