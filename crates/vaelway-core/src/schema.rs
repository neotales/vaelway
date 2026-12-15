//! Deterministic JSON Schema 2020-12 generator for [`crate::config::VaelwayConfig`].

use serde_json::{Map, Value, json};

/// Generates a deterministic JSON Schema (Draft 2020-12) describing [`crate::config::VaelwayConfig`],
/// every sub-section, type, default value, and configuration examples for AI agents and operators.
#[expect(clippy::too_many_lines, reason = "declarative schema document")]
pub fn vaelway_config_json_schema() -> Value {
    let mut defs = Map::new();
    insert_defs(&mut defs, schema_defs_scalars_and_listeners());
    insert_defs(&mut defs, schema_defs_routes());
    insert_defs(
        &mut defs,
        json!({
            "StaticResponseConfig": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "status": {"type": "integer", "minimum": 100, "maximum": 599, "default": 200},
                    "content_type": {"type": ["string", "null"], "default": null},
                    "body": {"type": "string", "maxLength": 65536, "default": "", "description": "At most 65536 UTF-8 bytes."},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}, "default": {}}
                }
            },
            "StaticRedirectConfig": {
                "type": "object", "additionalProperties": false, "required": ["to"],
                "properties": {"to": {"type": "string", "minLength": 1}, "status": {"type": "integer", "minimum": 300, "maximum": 399, "default": 308}}
            },
            "ForwardAuthConfig": {
                "type": "object", "additionalProperties": false, "required": ["url"],
                "properties": {
                    "url": {"type": "string", "pattern": "^https?://[^/]+", "description": "Absolute authentication subrequest URL."},
                    "timeout": {"$ref": "#/$defs/ConfigDuration", "default": "5s"},
                    "pass_headers": {"type": "array", "items": {"type": "string"}, "default": ["Cookie", "Authorization", "X-API-Key"]},
                    "copy_headers": {"type": "array", "items": {"type": "string"}, "default": []},
                    "on_error": {"type": "string", "enum": ["deny", "allow"], "default": "deny"}
                }
            }
        }),
    );
    insert_defs(&mut defs, schema_defs_services());
    insert_defs(&mut defs, schema_defs_resilience_and_security());
    insert_defs(&mut defs, schema_defs_tcp());
    insert_defs(&mut defs, schema_defs_tls());
    defs.insert("AcmeDnsConfig".into(), schema_dns());
    defs.insert("IpListConfig".into(), schema_def_ip_list());
    insert_defs(&mut defs, schema_defs_admin_and_observability());

    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://vaelway.neotales.dev/schemas/v1/vaelway.schema.json",
        "title": "VaelwayConfig",
        "description": "Declarative configuration schema for the Vaelway reverse proxy, TLS/ACME engine, L4 database/TLS router, and Blue/Green deployment controller.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "version": {
                "type": "integer",
                "const": 1,
                "default": 1,
                "description": "Configuration schema version (must be 1)."
            },
            "state_dir": {
                "type": "string",
                "default": "./vaelway-state",
                "description": "Directory for persistent runtime state (certificates, ACME account, deployment ledger, logs)."
            },
            "listeners": {
                "type": "object",
                "default": {},
                "description": "Named network listeners (HTTP, HTTPS, or L4 TCP).",
                "additionalProperties": { "$ref": "#/$defs/ListenerConfig" },
                "examples": [{
                    "http": { "bind": "0.0.0.0:80", "protocol": "http", "redirect_https_port": 443 },
                    "https": { "bind": "0.0.0.0:443", "protocol": "https", "tls": true, "http2": true }
                }]
            },
            "routes": {
                "type": "object",
                "default": {},
                "description": "Named L7 HTTP/HTTPS routing rules.",
                "additionalProperties": { "$ref": "#/$defs/HttpRouteConfig" },
                "examples": [{
                    "api": {
                        "hosts": ["api.example.com"],
                        "paths": ["/api/{*rest}"],
                        "service": "api",
                        "priority": 100
                    }
                }]
            },
            "services": {
                "type": "object",
                "default": {},
                "description": "Named L7 upstream backend services and Blue/Green deployment slots.",
                "additionalProperties": { "$ref": "#/$defs/ServiceConfig" }
            },
            "tcp_services": {
                "type": "object",
                "default": {},
                "description": "Named L4 TCP and protocol-aware TLS services (Postgres, MySQL, Redis, SNI passthrough).",
                "additionalProperties": { "$ref": "#/$defs/TcpServiceConfig" }
            },
            "ip_lists": {
                "type": "object",
                "default": {},
                "description": "Named IP/CIDR allow/deny feeds (inline, file, HTTP pull, or dynamic API bans).",
                "additionalProperties": { "$ref": "#/$defs/IpListConfig" }
            },
            "tls": { "$ref": "#/$defs/TlsConfig" },
            "acme": { "$ref": "#/$defs/AcmeConfig" },
            "admin": { "$ref": "#/$defs/AdminConfig" },
            "dashboard": { "$ref": "#/$defs/DashboardConfig" },
            "docker": { "$ref": "#/$defs/DockerProviderConfig" },
            "observability": { "$ref": "#/$defs/ObservabilityConfig" },
            "security": { "$ref": "#/$defs/GlobalSecurityConfig" }
        },
        "$defs": Value::Object(defs)
    })
}

fn insert_defs(target: &mut Map<String, Value>, chunk: Value) {
    if let Value::Object(map) = chunk {
        for (k, v) in map {
            target.insert(k, v);
        }
    }
}

fn schema_defs_scalars_and_listeners() -> Value {
    json!({
        "ConfigDuration": {
            "oneOf": [
                { "type": "integer", "minimum": 0 },
                { "type": "string", "pattern": "^[0-9_]+(ms|s|m|h|d)$" }
            ],
            "description": "Duration as integer milliseconds or human string (e.g., \"500ms\", \"30s\", \"2m\", \"24h\", \"7d\").",
            "examples": ["500ms", "30s", "5m", "6h"]
        },
        "ConfigByteSize": {
            "oneOf": [
                { "type": "integer", "minimum": 0 },
                { "type": "string", "pattern": "^[0-9_]+(b|k|kb|kib|m|mb|mib|g|gb|gib|t|tb|tib)$" }
            ],
            "description": "Byte size as integer bytes or human string (e.g., \"512b\", \"64kib\", \"10mb\", \"1gb\").",
            "examples": ["64kib", "1mb", "10mb", "1gb"]
        },
        "ListenerConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "bind": { "type": "string", "default": "0.0.0.0:8080", "description": "Socket address (IP:port) to bind." },
                "protocol": { "type": "string", "enum": ["http", "https", "tcp"], "default": "http" },
                "tls": { "type": "boolean", "default": false, "description": "Enable TLS termination on this listener." },
                "http2": { "type": "boolean", "default": true, "description": "Enable HTTP/2 ALPN negotiation." },
                "h2c": { "type": "boolean", "default": false, "description": "Accept cleartext HTTP/2 prior-knowledge on HTTP listeners." },
                "redirect_https_port": { "type": ["integer", "null"], "minimum": 1, "maximum": 65535, "default": null },
                "read_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "30s" },
                "write_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "30s" },
                "idle_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "60s" },
                "drain_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "15s" },
                "max_connections": { "type": ["integer", "null"], "minimum": 1, "default": 4096 },
                "proxy_protocol": { "$ref": "#/$defs/ProxyProtocolInboundConfig" },
                "http3": { "oneOf": [{ "$ref": "#/$defs/Http3Config" }, { "type": "null" }], "default": null }
            }
        },
        "Http3Config": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": true },
                "udp_bind": { "type": ["string", "null"], "default": null, "description": "UDP socket address; defaults to listener.bind." },
                "advertise_alt_svc": { "type": "boolean", "default": true },
                "alt_svc_max_age": { "type": "integer", "minimum": 0, "default": 86400, "description": "Alt-Svc max-age in seconds." },
                "max_concurrent_bidi_streams": { "type": "integer", "minimum": 1, "default": 100 },
                "max_idle_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "30s" },
                "enable_0rtt": { "type": "boolean", "default": false },
                "require_retry_token": { "type": "boolean", "default": false },
                "max_incoming": { "type": "integer", "minimum": 1, "default": 4096 },
                "max_header_list_size": { "$ref": "#/$defs/ConfigByteSize", "default": "64kib" }
            }
        },
        "ProxyProtocolVersion": {
            "type": "string",
            "enum": ["v1", "v2"],
            "description": "HAProxy PROXY protocol version."
        },
        "ProxyProtocolInboundConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "trusted_cidrs": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Direct peer CIDRs trusted to send PROXY headers; /0 is forbidden." },
                "trusted_lists": { "type": "array", "items": { "type": "string" }, "default": [] },
                "allow_versions": { "type": "array", "items": { "$ref": "#/$defs/ProxyProtocolVersion" }, "default": ["v1", "v2"] },
                "read_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "2s" },
                "max_header_bytes": { "$ref": "#/$defs/ConfigByteSize", "default": "4kib", "description": "16..=65536 bytes; bare integer or byte-size string." }
            }
        }
    })
}

#[expect(clippy::too_many_lines, reason = "declarative schema document")]
fn schema_defs_routes() -> Value {
    let mut defs = serde_json::Map::new();
    defs.insert("FileServerConfig".to_owned(), schema_def_file_server());
    defs.insert("CorsConfig".to_owned(), schema_def_cors());
    defs.insert("CompressionConfig".to_owned(), schema_def_compression());
    defs.insert(
        "TrafficMirrorConfig".to_owned(),
        schema_def_traffic_mirror(),
    );
    defs.insert(
        "CompressionAlgorithm".to_owned(),
        json!({"type": "string", "enum": ["zstd", "br", "gzip"], "description": "Dynamic compression algorithm (`brotli` accepted as alias for `br`)."}),
    );
    defs.insert(
        "ZstdLevel".to_owned(),
        json!({"type": "string", "enum": ["fastest", "default", "better"], "default": "fastest"}),
    );
    defs.insert(
        "JwtAlgorithm".to_owned(),
        json!({"type": "string", "enum": ["EdDSA", "ES256", "ES384", "RS256"], "default": "EdDSA", "description": "Asymmetric JWT signing algorithm (`none` and `HS*` are never accepted)."}),
    );
    let rest = json!({
        "HttpRouteConfig": {
            "type": "object",
            "additionalProperties": false,
            "oneOf": [
                {"required": ["service"], "properties": {"service": {"minLength": 1}, "respond": {"type": "null"}, "redirect": {"type": "null"}, "file_server": {"type": "null"}}},
                {"required": ["respond"], "properties": {"service": {"const": ""}, "respond": {"type": "object"}, "redirect": {"type": "null"}, "file_server": {"type": "null"}}},
                {"required": ["redirect"], "properties": {"service": {"const": ""}, "respond": {"type": "null"}, "redirect": {"type": "object"}, "file_server": {"type": "null"}}},
                {"required": ["file_server"], "properties": {"service": {"const": ""}, "respond": {"type": "null"}, "redirect": {"type": "null"}, "file_server": {"type": "object"}}}
            ],
            "properties": {
                "priority": { "type": "integer", "default": 0, "description": "Higher priority wins when routes tie." },
                "hosts": { "type": "array", "items": { "type": "string" }, "default": [] },
                "paths": { "type": "array", "items": { "type": "string" }, "default": [] },
                "methods": { "type": "array", "items": { "type": "string" }, "default": [] },
                "headers": {
                    "type": "object",
                    "default": {},
                    "additionalProperties": { "$ref": "#/$defs/HeaderMatch" }
                },
                "service": { "type": "string", "description": "Target key in top-level services map." },
                "respond": {"oneOf": [{"$ref": "#/$defs/StaticResponseConfig"}, {"type": "null"}], "default": null},
                "redirect": {"oneOf": [{"$ref": "#/$defs/StaticRedirectConfig"}, {"type": "null"}], "default": null},
                "file_server": {"oneOf": [{"$ref": "#/$defs/FileServerConfig"}, {"type": "null"}], "default": null},
                "forward_auth": {"oneOf": [{"$ref": "#/$defs/ForwardAuthConfig"}, {"type": "null"}], "default": null},
                "rewrite": { "oneOf": [{ "$ref": "#/$defs/PathRewriteConfig" }, { "type": "null" }], "default": null },
                "timeouts": { "oneOf": [{ "$ref": "#/$defs/RouteTimeoutsConfig" }, { "type": "null" }], "default": null },
                "retry": { "oneOf": [{ "$ref": "#/$defs/RetryConfig" }, { "type": "null" }], "default": null },
                "rate_limit": { "oneOf": [{ "$ref": "#/$defs/RateLimitConfig" }, { "type": "null" }], "default": null },
                "jwt_auth": { "oneOf": [{ "$ref": "#/$defs/JwtAuthConfig" }, { "type": "null" }], "default": null },
                "oidc": { "oneOf": [{ "$ref": "#/$defs/OidcConfig" }, { "type": "null" }], "default": null },
                "ip_filter": { "oneOf": [{ "$ref": "#/$defs/IpFilterConfig" }, { "type": "null" }], "default": null },
                "max_body_bytes": { "oneOf": [{ "$ref": "#/$defs/ConfigByteSize" }, { "type": "null" }], "default": null, "description": "Zero means unlimited streaming; null inherits security.default_max_body_bytes (10mb)." },
                "security_headers": { "oneOf": [{ "$ref": "#/$defs/SecurityHeadersConfig" }, { "type": "null" }], "default": null },
                "cors": { "oneOf": [{ "$ref": "#/$defs/CorsConfig" }, { "type": "null" }], "default": null },
                "compression": { "oneOf": [{ "$ref": "#/$defs/CompressionConfig" }, { "type": "null" }], "default": null },
                "mirror": { "oneOf": [{ "$ref": "#/$defs/TrafficMirrorConfig" }, { "type": "null" }], "default": null, "description": "Bounded async traffic mirroring; only valid on service routes." },
                "request_headers": { "$ref": "#/$defs/HeaderMutationConfig" },
                "response_headers": { "$ref": "#/$defs/HeaderMutationConfig" },
                "websocket": { "type": "boolean", "default": true }
            }
        },
        "HeaderMatch": {
            "oneOf": [
                { "type": "string" },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "exact": { "type": ["string", "null"] },
                        "prefix": { "type": ["string", "null"] },
                        "present": { "type": ["boolean", "null"] }
                    }
                }
            ]
        },
        "PathRewriteConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "strip_prefix": { "type": ["string", "null"], "default": null },
                "add_prefix": { "type": ["string", "null"], "default": null },
                "replace_path": { "type": ["string", "null"], "default": null }
            }
        },
        "RouteTimeoutsConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "request": { "oneOf": [{ "$ref": "#/$defs/ConfigDuration" }, { "type": "null" }], "default": null },
                "idle": { "oneOf": [{ "$ref": "#/$defs/ConfigDuration" }, { "type": "null" }], "default": null }
            }
        },
        "HeaderMutationConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "set": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "add": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "remove": { "type": "array", "items": { "type": "string" }, "default": [] }
            }
        }
    });
    if let Value::Object(map) = rest {
        defs.extend(map);
    }
    Value::Object(defs)
}

fn schema_def_cors() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "enabled": { "type": "boolean", "default": true },
            "allow_origins": { "type": "array", "items": { "type": "string" }, "default": [] },
            "allow_methods": {
                "type": "array",
                "items": { "type": "string" },
                "default": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
            },
            "allow_headers": { "type": "array", "items": { "type": "string" }, "default": [] },
            "expose_headers": { "type": "array", "items": { "type": "string" }, "default": [] },
            "allow_credentials": { "type": "boolean", "default": false },
            "max_age": { "oneOf": [{ "$ref": "#/$defs/ConfigDuration" }, { "type": "null" }], "default": null },
            "allow_private_network": { "type": "boolean", "default": false }
        }
    })
}

fn schema_def_file_server() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["root"],
        "properties": {
            "root": { "type": "string", "minLength": 1 },
            "index": { "type": "array", "items": { "type": "string", "minLength": 1 }, "default": ["index.html"] },
            "fallback": { "type": ["string", "null"], "default": null },
            "precompressed": { "type": "boolean", "default": false },
            "browse": { "type": "boolean", "const": false, "default": false },
            "etag": { "type": "boolean", "default": true },
            "cache_control": { "type": ["string", "null"], "default": null },
            "hidden_files": { "type": "boolean", "default": false }
        }
    })
}

fn schema_defs_services() -> Value {
    json!({
        "ServiceConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "preserve_host": {"type": "boolean", "default": true},
                "upstream_host": {"type": ["string", "null"], "default": null},
                "protocol": { "type": "string", "enum": ["http1", "h2c", "grpc", "https"], "default": "http1" },
                "lb": { "type": "string", "enum": ["round_robin", "weighted", "least_conn", "ip_hash"], "default": "round_robin" },
                "slots": { "type": "object", "additionalProperties": { "$ref": "#/$defs/SlotConfig" }, "default": {} },
                "upstreams": { "type": "array", "items": { "$ref": "#/$defs/UpstreamConfig" }, "default": [] },
                "slot_pinning": { "oneOf": [{ "$ref": "#/$defs/SlotPinningConfig" }, { "type": "null" }], "default": null },
                "auto_rollback": { "oneOf": [{ "$ref": "#/$defs/AutoRollbackConfig" }, { "type": "null" }], "default": null },
                "health_check": { "oneOf": [{ "$ref": "#/$defs/HealthCheckConfig" }, { "type": "null" }], "default": null },
                "passive_health": { "oneOf": [{ "$ref": "#/$defs/PassiveHealthConfig" }, { "type": "null" }], "default": null },
                "circuit_breaker": { "oneOf": [{ "$ref": "#/$defs/CircuitBreakerConfig" }, { "type": "null" }], "default": null },
                "bulkhead": { "oneOf": [{ "$ref": "#/$defs/BulkheadConfig" }, { "type": "null" }], "default": null },
                "tls_upstream": { "$ref": "#/$defs/UpstreamTlsConfig" },
                "proxy_protocol_out": { "oneOf": [{ "$ref": "#/$defs/ProxyProtocolVersion" }, { "type": "null" }], "default": null },
                "connect_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "5s" },
                "request_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "30s" }
            }
        },
        "SlotConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "weight": { "type": "integer", "minimum": 0, "maximum": 100, "default": 0 },
                "upstreams": { "type": "array", "items": { "$ref": "#/$defs/UpstreamConfig" }, "default": [] }
            }
        },
        "UpstreamConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "address": { "type": "string", "description": "Upstream host:port address." },
                "weight": { "type": "integer", "minimum": 0, "default": 1 },
                "max_conns": { "type": ["integer", "null"], "minimum": 1, "default": null }
            }
        },
        "SlotPinningConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "header": { "type": ["string", "null"], "default": null },
                "cookie": { "type": ["string", "null"], "default": null },
                "allow_unhealthy": { "type": "boolean", "default": false }
            }
        },
        "AutoRollbackConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "watch_window": { "$ref": "#/$defs/ConfigDuration", "default": "60s" },
                "eval_interval": { "$ref": "#/$defs/ConfigDuration", "default": "1s" },
                "error_rate_threshold": { "type": "number", "exclusiveMinimum": 0.0, "maximum": 1.0, "default": 0.05 },
                "min_requests": { "type": "integer", "minimum": 0, "default": 20 },
                "consecutive_failures": { "type": "integer", "minimum": 0, "default": 10 }
            }
        },
        "HealthCheckConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "host": {"type": ["string", "null"], "default": null},
                "method": {"type": "string", "default": "GET"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}, "default": {}},
                "path": { "type": "string", "default": "/healthz" },
                "interval": { "$ref": "#/$defs/ConfigDuration", "default": "10s" },
                "timeout": { "$ref": "#/$defs/ConfigDuration", "default": "2s" },
                "healthy_threshold": { "type": "integer", "minimum": 1, "default": 2 },
                "unhealthy_threshold": { "type": "integer", "minimum": 1, "default": 3 },
                "expected_statuses": { "type": "array", "items": { "type": "integer" }, "default": [] }
            }
        },
        "PassiveHealthConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "consecutive_failures": { "type": "integer", "minimum": 1, "default": 5 },
                "eject_duration": { "$ref": "#/$defs/ConfigDuration", "default": "30s" }
            }
        }
    })
}

#[expect(clippy::too_many_lines, reason = "declarative schema document")]
fn schema_defs_resilience_and_security() -> Value {
    json!({
        "RetryConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "max_attempts": { "type": "integer", "minimum": 1, "default": 3 },
                "base_delay": { "$ref": "#/$defs/ConfigDuration", "default": "50ms" },
                "max_delay": { "$ref": "#/$defs/ConfigDuration", "default": "1s" },
                "budget": { "$ref": "#/$defs/ConfigDuration", "default": "5s" },
                "retry_on_status": { "type": "boolean", "default": true },
                "max_buffered_body_bytes": { "$ref": "#/$defs/ConfigByteSize", "default": "1mb" }
            }
        },
        "RateLimitConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "per_second": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "per_minute": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "per_hour": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "per_day": { "type": ["integer", "null"], "minimum": 1, "default": null },
                "key_by": {
                    "oneOf": [
                        { "type": "string", "enum": ["ip", "route_and_ip"] },
                        {
                            "type": "object",
                            "required": ["header"],
                            "properties": { "header": { "type": "string" } }
                        }
                    ],
                    "default": "ip"
                },
                "route_limit": { "type": ["integer", "null"], "minimum": 1, "default": null }
            }
        },
        "CircuitBreakerConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "failure_threshold": { "type": "integer", "minimum": 1, "default": 5 },
                "break_duration": { "$ref": "#/$defs/ConfigDuration", "default": "30s" }
            }
        },
        "BulkheadConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "max_in_flight": { "type": "integer", "minimum": 1, "default": 256 },
                "max_queue": { "type": "integer", "minimum": 0, "default": 64 }
            }
        },
        "JwtAuthConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "jwks_json": { "type": ["string", "null"], "default": null },
                "jwks_url": { "type": ["string", "null"], "default": null },
                "jwks_refresh": { "$ref": "#/$defs/ConfigDuration", "default": "5m" },
                "jwks_min_refresh_interval": { "$ref": "#/$defs/ConfigDuration", "default": "10s" },
                "allowed_algorithms": { "type": "array", "items": { "$ref": "#/$defs/JwtAlgorithm" }, "default": ["EdDSA", "ES384", "ES256", "RS256"] },
                "allow_insecure_http": { "type": "boolean", "default": false },
                "allow_private_ips": { "type": "boolean", "default": false },
                "issuer": { "type": ["string", "null"], "default": null },
                "audience": { "type": ["string", "null"], "default": null },
                "required_scopes": { "type": "array", "items": { "type": "string" }, "default": [] },
                "clock_skew": { "$ref": "#/$defs/ConfigDuration", "default": "30s" },
                "forward_claims_headers": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} }
            }
        },
        "OidcUnauthAction": {
            "type": "string", "enum": ["redirect", "unauthorized401"], "default": "redirect",
            "description": "Unauthenticated action for an OIDC-protected route."
        },
        "OidcConfig": {
            "type": "object",
            "additionalProperties": false,
            "oneOf": [
                {"required": ["enabled"], "properties": {"enabled": {"const": false}}},
                {"required": ["issuer", "client_id", "redirect_url", "cookie_secret"], "properties": {"enabled": {"enum": [true]}, "cookie_secret": {"type": "string", "format": "password", "writeOnly": true, "minLength": 32}}}
            ],
            "properties": {
                "enabled": { "type": "boolean", "default": true },
                "issuer": { "type": "string", "pattern": "^https?://[^/\\s]+", "description": "IdP issuer URL (https unless allow_insecure_http)." },
                "client_id": { "type": "string", "minLength": 1 },
                "client_secret": { "type": ["string", "null"], "format": "password", "writeOnly": true, "default": null },
                "redirect_url": { "type": "string", "pattern": "^https?://[^/\\s]+/", "description": "Absolute OIDC callback URL registered with the IdP." },
                "scopes": { "type": "array", "items": { "type": "string" }, "default": ["openid", "profile", "email"] },
                "cookie_name": { "type": "string", "pattern": "^[A-Za-z0-9._-]+$", "default": "vaelway_oidc" },
                "cookie_secret": { "type": "string", "format": "password", "writeOnly": true, "minLength": 32 },
                "session_ttl": { "$ref": "#/$defs/ConfigDuration", "default": "8h" },
                "unauthenticated_action": { "$ref": "#/$defs/OidcUnauthAction", "default": "redirect" },
                "forward_claims_headers": { "type": "object", "additionalProperties": { "type": "string" }, "default": {} },
                "required_groups": { "type": "array", "items": { "type": "string" }, "default": [] },
                "groups_claim": { "type": "string", "minLength": 1, "default": "groups" },
                "allow_insecure_http": { "type": "boolean", "default": false },
                "allow_private_ips": { "type": "boolean", "default": false }
            }
        },
        "IpFilterConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "allow": { "type": "array", "items": { "type": "string" }, "default": [] },
                "deny": { "type": "array", "items": { "type": "string" }, "default": [] },
                "allow_lists": { "type": "array", "items": { "type": "string" }, "default": [] },
                "deny_lists": { "type": "array", "items": { "type": "string" }, "default": [] }
            }
        },
        "SecurityHeadersConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "hsts": { "type": "boolean", "default": true },
                "hsts_max_age": { "type": "integer", "default": 31_536_000 },
                "hsts_include_subdomains": { "type": "boolean", "default": false },
                "x_content_type_options": { "type": ["string", "null"], "default": "nosniff" },
                "x_frame_options": { "type": ["string", "null"], "default": "DENY" },
                "referrer_policy": { "type": ["string", "null"], "default": "strict-origin-when-cross-origin" },
                "content_security_policy": { "type": ["string", "null"], "default": null }
            }
        },
        "GlobalSecurityConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "trusted_proxies": { "type": "array", "items": { "type": "string" }, "default": [] },
                "trusted_proxies_lists": { "type": "array", "items": { "type": "string" }, "default": [] },
                "ip_filter": { "oneOf": [{ "$ref": "#/$defs/IpFilterConfig" }, { "type": "null" }], "default": null },
                "ip_filter_use_forwarded_ip": { "type": "boolean", "default": false },
                "default_max_body_bytes": { "$ref": "#/$defs/ConfigByteSize", "default": "10mb" },
                "compression": { "oneOf": [{ "$ref": "#/$defs/CompressionConfig" }, { "type": "null" }], "default": null }
            }
        }
    })
}

fn schema_def_compression() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "enabled": { "type": "boolean", "default": true },
            "algorithms": {
                "type": "array",
                "items": { "$ref": "#/$defs/CompressionAlgorithm" },
                "default": ["zstd", "br", "gzip"]
            },
            "min_bytes": { "$ref": "#/$defs/ConfigByteSize", "default": "1kib" },
            "gzip_level": { "type": "integer", "minimum": 1, "maximum": 9, "default": 4 },
            "brotli_quality": { "type": "integer", "minimum": 0, "maximum": 11, "default": 4 },
            "zstd_level": { "$ref": "#/$defs/ZstdLevel", "default": "fastest" },
            "exclude_content_types": { "type": "array", "items": { "type": "string" }, "default": [] }
        }
    })
}

fn schema_def_traffic_mirror() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["service"],
        "properties": {
            "service": { "type": "string", "minLength": 1, "description": "Target service name; may equal the route service to shadow a staged weight-0 slot." },
            "slot": { "type": ["string", "null"], "default": null, "description": "Optional explicit slot (weight 0 allowed)." },
            "percentage": { "type": "number", "minimum": 0.0, "maximum": 100.0, "default": 100.0 },
            "timeout": { "$ref": "#/$defs/ConfigDuration", "default": "2s" },
            "max_body_bytes": { "$ref": "#/$defs/ConfigByteSize", "default": "1mib", "description": "0 means headers-only mirroring with an empty body." },
            "max_in_flight": { "type": "integer", "minimum": 1, "maximum": 65536, "default": 256 },
            "strip_headers": { "type": "array", "items": { "type": "string" }, "default": [], "description": "Header names stripped case-insensitively from mirrored requests." }
        }
    })
}

fn schema_def_ip_list() -> Value {
    json!({
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["source"],
                "properties": {
                    "source": { "const": "inline" },
                    "cidrs": { "type": "array", "items": { "type": "string" }, "default": [] },
                    "allow_catch_all": { "type": "boolean", "default": false }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["source", "path"],
                "properties": {
                    "source": { "const": "file" },
                    "path": { "type": "string" },
                    "poll_interval": { "$ref": "#/$defs/ConfigDuration", "default": "5s" },
                    "max_entries": { "type": "integer", "minimum": 1, "default": 250_000 },
                    "min_entries": { "type": "integer", "minimum": 0, "default": 0 },
                    "allow_catch_all": { "type": "boolean", "default": false }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["source", "url"],
                "properties": {
                    "source": { "const": "http" },
                    "url": { "type": "string" },
                    "interval": { "$ref": "#/$defs/ConfigDuration", "default": "15m" },
                    "timeout": { "$ref": "#/$defs/ConfigDuration", "default": "30s" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string", "format": "password", "writeOnly": true },
                        "default": {}
                    },
                    "allow_insecure_http": { "type": "boolean", "default": false },
                    "allow_private_ips": { "type": "boolean", "default": false },
                    "max_bytes": { "$ref": "#/$defs/ConfigByteSize", "default": "8mib" },
                    "max_entries": { "type": "integer", "minimum": 1, "default": 250_000 },
                    "min_entries": { "type": "integer", "minimum": 0, "default": 0 },
                    "max_stale": { "$ref": "#/$defs/ConfigDuration", "default": "1d" },
                    "allow_catch_all": { "type": "boolean", "default": false }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["source"],
                "properties": {
                    "source": { "const": "api" },
                    "max_entries": { "type": "integer", "minimum": 1, "default": 50_000 },
                    "default_ttl": { "oneOf": [{ "$ref": "#/$defs/ConfigDuration" }, { "type": "null" }], "default": null },
                    "allow_catch_all": { "type": "boolean", "default": false }
                }
            }
        ]
    })
}

fn schema_defs_tcp() -> Value {
    json!({
        "TcpServiceConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "listener": { "type": "string" },
                "mode": {
                    "type": "string",
                    "enum": ["tcp", "raw_tls", "redis", "sni_passthrough", "postgres", "mysql"],
                    "default": "tcp"
                },
                "sni": { "type": "array", "items": { "type": "string" }, "default": [] },
                "lb": { "type": "string", "enum": ["round_robin", "weighted", "least_conn", "ip_hash"], "default": "round_robin" },
                "upstreams": { "type": "array", "items": { "$ref": "#/$defs/UpstreamConfig" }, "default": [] },
                "upstream_tls": { "$ref": "#/$defs/UpstreamTlsConfig" },
                "proxy_protocol_out": { "oneOf": [{ "$ref": "#/$defs/ProxyProtocolVersion" }, { "type": "null" }], "default": null },
                "require_tls": { "type": "boolean", "default": true },
                "health_check": { "oneOf": [{ "$ref": "#/$defs/TcpHealthCheckConfig" }, { "type": "null" }], "default": null },
                "ip_filter": { "oneOf": [{ "$ref": "#/$defs/IpFilterConfig" }, { "type": "null" }], "default": null },
                "connect_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "5s" },
                "idle_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "5m" }
            }
        },
        "TcpHealthCheckConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "interval": { "$ref": "#/$defs/ConfigDuration", "default": "10s" },
                "timeout": { "$ref": "#/$defs/ConfigDuration", "default": "2s" },
                "healthy_threshold": { "type": "integer", "minimum": 1, "default": 2 },
                "unhealthy_threshold": { "type": "integer", "minimum": 1, "default": 3 }
            }
        },
        "UpstreamTlsConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "server_name": { "type": ["string", "null"], "default": null },
                "insecure_skip_verify": { "type": "boolean", "default": false },
                "ca_pem": { "type": ["string", "null"], "default": null },
                "client_cert_pem": { "type": ["string", "null"], "default": null },
                "client_key_pem": { "type": ["string", "null"], "default": null },
                "postgres_direct": { "type": "boolean", "default": false }
            }
        }
    })
}

fn schema_defs_tls() -> Value {
    json!({
        "TlsConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "store": { "$ref": "#/$defs/CertStoreConfig" },
                "fallback_self_signed": { "type": "boolean", "default": false },
                "dev_ca": { "$ref": "#/$defs/DevCaConfig" },
                "client_ca_pem": { "type": ["string", "null"], "default": null },
                "require_client_cert": { "type": "boolean", "default": false },
                "min_version": { "type": "string", "enum": ["tls12", "tls13"], "default": "tls12" },
                "static_certs": { "type": "array", "items": { "$ref": "#/$defs/StaticCertEntry" }, "default": [] }
            }
        },
        "CertStoreConfig": {
            "oneOf": [
                {
                    "type": "object",
                    "required": ["type", "dir"],
                    "properties": {
                        "type": { "const": "file" },
                        "dir": { "type": "string", "default": "./vaelway-state/certs" },
                        "age_encrypt": { "type": "boolean", "default": false },
                        "age_recipient": { "type": ["string", "null"], "default": null },
                        "age_identity_file": { "type": ["string", "null"], "default": null }
                    }
                },
                {
                    "type": "object",
                    "required": ["type"],
                    "properties": {
                        "type": { "const": "memory" }
                    }
                }
            ]
        },
        "DevCaConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "common_name": { "type": "string", "default": "Vaelway Local Dev CA" },
                "validity_days": { "type": "integer", "minimum": 1, "default": 365 },
                "leaf_validity_days": { "type": "integer", "minimum": 1, "default": 90 }
            }
        },
        "StaticCertEntry": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "domains": { "type": "array", "items": { "type": "string" }, "default": [] },
                "cert_pem": { "type": "string" },
                "key_pem": { "type": "string" }
            }
        },
        "AcmeConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "directory_url": { "type": "string", "default": "https://acme-v02.api.letsencrypt.org/directory" },
                "email": { "type": ["string", "null"], "default": null },
                "agree_tos": { "type": "boolean", "default": false },
                "challenge": { "type": "string", "enum": ["http-01", "tls-alpn-01", "dns-01"], "default": "http-01" },
                "dns": { "oneOf": [{ "$ref": "#/$defs/AcmeDnsConfig" }, { "type": "null" }], "default": null },
                "domains": { "type": "array", "items": { "type": "string" }, "default": [] },
                "renew_before_days": { "type": "integer", "minimum": 1, "default": 30 },
                "check_interval": { "$ref": "#/$defs/ConfigDuration", "default": "6h" },
                "custom_ca_pem": { "type": ["string", "null"], "default": null },
                "eab_kid": { "type": ["string", "null"], "default": null },
                "eab_hmac_key": { "type": ["string", "null"], "format": "password", "writeOnly": true, "default": null },
                "on_demand": { "oneOf": [{ "$ref": "#/$defs/OnDemandTlsConfig" }, { "type": "null" }], "default": null }
            }
        },
        "OnDemandTlsConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": true },
                "ask_url": { "type": ["string", "null"], "default": null },
                "allowed_domain_suffixes": { "type": "array", "items": { "type": "string" }, "default": [] },
                "allow_insecure_http": { "type": "boolean", "default": false },
                "allow_private_ips": { "type": "boolean", "default": true },
                "ask_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "3s" },
                "issuance_timeout": { "$ref": "#/$defs/ConfigDuration", "default": "20s" },
                "negative_cache_ttl": { "$ref": "#/$defs/ConfigDuration", "default": "5m" },
                "max_certificates": { "type": "integer", "minimum": 1, "default": 10000 },
                "max_concurrent_issuances": { "type": "integer", "minimum": 1, "default": 4 },
                "rate_limit_per_minute": { "type": "integer", "minimum": 1, "default": 20 }
            }
        }
    })
}

#[expect(clippy::too_many_lines, reason = "declarative DNS provider variants")]
fn schema_dns() -> Value {
    let variants = [
        (
            "cloudflare",
            vec!["api_token"],
            vec!["api_token"],
            vec!["zone_id", "api_base_url"],
        ),
        (
            "porkbun",
            vec!["api_key", "secret_api_key"],
            vec!["api_key", "secret_api_key"],
            vec!["zone", "api_base_url"],
        ),
        (
            "route53",
            vec!["access_key_id", "secret_access_key", "session_token"],
            vec!["access_key_id", "secret_access_key"],
            vec!["hosted_zone_id", "region", "api_base_url"],
        ),
        (
            "azure_dns",
            vec!["client_secret", "access_token"],
            vec!["subscription_id", "resource_group", "zone_name"],
            vec![
                "subscription_id",
                "resource_group",
                "zone_name",
                "tenant_id",
                "client_id",
                "api_base_url",
                "token_base_url",
            ],
        ),
        (
            "google_cloud_dns",
            vec!["service_account_json", "access_token"],
            vec!["project", "managed_zone"],
            vec![
                "project",
                "managed_zone",
                "service_account_file",
                "api_base_url",
                "token_url",
            ],
        ),
    ];
    let mut providers: Vec<_> = variants.into_iter().map(|(provider, secrets, required, strings)| {
        let mut properties = Map::new();
        properties.insert("provider".into(), json!({"const":provider}));
        properties.insert("propagation_delay".into(), json!({"$ref":"#/$defs/ConfigDuration","default":"5s"}));
        properties.insert("ttl".into(), json!({"type":"integer","minimum":0,"maximum":4_294_967_295_u64,"default":60,"description":"TXT TTL; Porkbun automatically enforces minimum 600 seconds."}));
        for name in secrets {
            properties.insert(name.into(), if required.contains(&name) { json!({"type":"string","minLength":1,"format":"password","writeOnly":true}) } else { json!({"type":["string","null"],"minLength":1,"format":"password","writeOnly":true,"default":null}) });
        }
        for name in strings {
            properties.insert(name.into(), if required.contains(&name) { json!({"type":"string","minLength":1}) } else if name == "region" { json!({"type":"string","default":"us-east-1"}) } else { json!({"type":["string","null"],"default":null}) });
        }
        let mut required: Vec<_> = required.into_iter().collect();
        required.push("provider");
        let mut schema = json!({"type":"object","additionalProperties":false,"required":required,"properties":properties});
        if provider == "azure_dns" {
            schema["anyOf"] = json!([
                {"required":["access_token"],"properties":{"access_token":{"type":"string","minLength":1}}},
                {"required":["tenant_id","client_id","client_secret"],"properties":{"tenant_id":{"type":"string","minLength":1},"client_id":{"type":"string","minLength":1},"client_secret":{"type":"string","minLength":1}}}
            ]);
        } else if provider == "google_cloud_dns" {
            schema["anyOf"] = json!([
                {"required":["access_token"],"properties":{"access_token":{"type":"string","minLength":1}}},
                {"required":["service_account_json"],"properties":{"service_account_json":{"type":"string","minLength":1}}},
                {"required":["service_account_file"],"properties":{"service_account_file":{"type":"string","minLength":1}}}
            ]);
        }
        schema
    }).collect();
    providers.push(json!({
        "type":"object","additionalProperties":false,"required":["provider"],
        "properties":{
            "provider":{"const":"httpreq"},
            "propagation_delay":{"$ref":"#/$defs/ConfigDuration","default":"5s"},
            "ttl":{"type":"integer","minimum":0,"maximum":4_294_967_295_u64,"default":60},
            "endpoint":{"type":"string","default":"","description":"Base webhook URL; derived present/cleanup URLs are <endpoint>/present and <endpoint>/cleanup. May be empty only when both present_url and cleanup_url are set."},
            "present_url":{"type":["string","null"],"default":null},
            "cleanup_url":{"type":["string","null"],"default":null},
            "auth_header":{"type":["string","null"],"default":null,"description":"Header carrying auth_token; defaults to Authorization when auth_token is set."},
            "auth_token":{"type":["string","null"],"minLength":1,"format":"password","writeOnly":true,"default":null},
            "username":{"type":["string","null"],"default":null},
            "password":{"type":["string","null"],"minLength":1,"format":"password","writeOnly":true,"default":null},
            "headers":{"type":"object","additionalProperties":{"type":"string","format":"password","writeOnly":true},"default":{}},
            "allow_insecure_http":{"type":"boolean","default":false},
            "allow_private_ips":{"type":"boolean","default":true,"description":"Link-local metadata ranges remain blocked regardless."},
            "timeout":{"$ref":"#/$defs/ConfigDuration","default":"15s"}
        }
    }));
    providers.push(json!({
        "type":"object","additionalProperties":false,"required":["provider","program"],
        "properties":{
            "provider":{"const":"exec"},
            "propagation_delay":{"$ref":"#/$defs/ConfigDuration","default":"5s"},
            "ttl":{"type":"integer","minimum":0,"maximum":4_294_967_295_u64,"default":60},
            "program":{"type":"string","minLength":1,"description":"Program executed directly, never through a shell."},
            "args":{"type":"array","items":{"type":"string"},"default":[],"description":"Static prefix args before action, fqdn, and value."},
            "timeout":{"$ref":"#/$defs/ConfigDuration","default":"30s"},
            "env_allowlist":{"type":"array","items":{"type":"string"},"default":[],"description":"Only these parent env vars are copied to the child."},
            "env":{"type":"object","additionalProperties":{"type":"string","format":"password","writeOnly":true},"default":{}}
        }
    }));
    json!({"description":"DNS-01 provider credentials (always redacted in API responses), TTL and propagation delay. Explicit zones are recommended for multi-label public suffixes.","oneOf":providers})
}

fn schema_defs_admin_and_observability() -> Value {
    json!({
        "AdminUserConfig": {
            "type": "object", "additionalProperties": false,
            "required": ["username", "password_hash"],
            "properties": {
                "username": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-9;-~]+$"},
                "password_hash": {"type": "string", "format": "password", "writeOnly": true, "pattern": "^\\$argon2id\\$"},
                "roles": {"type": "array", "items": {"type": "string"}, "default": []}
            }
        },
        "TrustedProxyAuthConfig": {
            "type": "object", "additionalProperties": false,
            "properties": {
                "enabled": {"type": "boolean", "default": false},
                "trusted_cidrs": {"type": "array", "items": {"type": "string"}, "default": [], "description": "Direct peer CIDRs; /0 is forbidden."},
                "trusted_lists": {"type": "array", "items": {"type": "string"}, "default": [], "description": "Named IP lists of direct trusted proxy peers."},
                "user_header": {"type": "string", "minLength": 1, "default": "X-Forwarded-User"},
                "groups_header": {"type": ["string", "null"], "default": null},
                "required_groups": {"type": "array", "items": {"type": "string"}, "default": []},
                "shared_secret_header": {"type": ["string", "null"], "default": null},
                "shared_secret": {"type": ["string", "null"], "format": "password", "writeOnly": true, "default": null}
            }
        },
        "AdminConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "users": {"type": "array", "items": {"$ref": "#/$defs/AdminUserConfig"}, "default": []},
                "session_secret": {"type": ["string", "null"], "format": "password", "writeOnly": true, "minLength": 16, "default": null},
                "session_ttl": {"$ref": "#/$defs/ConfigDuration", "default": "8h", "description": "60s through 30d inclusive."},
                "trusted_proxy": {"oneOf": [{"$ref": "#/$defs/TrustedProxyAuthConfig"}, {"type": "null"}], "default": null},
                "bind": { "type": "string", "default": "127.0.0.1:9090" },
                "bearer_tokens": { "type": "array", "items": { "type": "string", "format": "password", "writeOnly": true }, "default": [] },
                "jwt": { "oneOf": [{ "$ref": "#/$defs/JwtAuthConfig" }, { "type": "null" }], "default": null },
                "oidc": { "oneOf": [{ "$ref": "#/$defs/OidcConfig" }, { "type": "null" }], "default": null },
                "ip_filter": { "oneOf": [{ "$ref": "#/$defs/IpFilterConfig" }, { "type": "null" }], "default": null },
                "allow_insecure_no_auth": { "type": "boolean", "default": false },
                "metrics_path": { "type": "string", "default": "/metrics" },
                "audit_log_path": { "type": ["string", "null"], "default": null }
            }
        },
        "DashboardConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": true },
                "base_path": { "type": "string", "default": "/ui" }
            }
        },
        "DockerProviderConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "api_version": {"type": ["string", "null"], "default": null, "description": "Explicit Docker API version or auto negotiation."},
                "enabled": { "type": "boolean", "default": false },
                "endpoint": { "type": "string", "default": "unix:///var/run/docker.sock" },
                "label_prefix": { "type": "string", "default": "vaelway" },
                "exposed_by_default": { "type": "boolean", "default": false },
                "network": { "type": ["string", "null"], "default": null },
                "poll_fallback_interval": { "$ref": "#/$defs/ConfigDuration", "default": "30s" }
            }
        },
        "ObservabilityConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "log_level": { "type": "string", "default": "info" },
                "access_log": { "$ref": "#/$defs/FileLogConfig" },
                "error_log": { "$ref": "#/$defs/FileLogConfig" },
                "prometheus_enabled": { "type": "boolean", "default": true },
                "otel": { "$ref": "#/$defs/OtelConfig" }
            }
        },
        "FileLogConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "path": { "type": "string" },
                "format": { "type": "string", "enum": ["json", "combined"], "default": "json" },
                "rotation": { "type": "string", "enum": ["daily", "hourly", "never"], "default": "daily" }
            }
        },
        "OtelConfig": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean", "default": false },
                "service_name": { "type": "string", "default": "vaelway" },
                "endpoint": { "type": ["string", "null"], "default": null },
                "sample_rate": { "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 1.0 },
                "export_interval": { "$ref": "#/$defs/ConfigDuration", "default": "5s" },
                "batch_size": { "type": "integer", "minimum": 1, "default": 128 }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk_password_format(value: &Value, found: &mut usize) {
        match value {
            Value::Object(map) => {
                if map.get("format").is_some_and(|f| f == "password") {
                    *found += 1;
                    assert_eq!(
                        map.get("writeOnly"),
                        Some(&Value::Bool(true)),
                        "password-formatted schema must be writeOnly: {map:?}"
                    );
                }
                for v in map.values() {
                    walk_password_format(v, found);
                }
            }
            Value::Array(items) => {
                for v in items {
                    walk_password_format(v, found);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn every_password_format_is_write_only() {
        let schema = vaelway_config_json_schema();
        let mut found = 0;
        walk_password_format(&schema, &mut found);
        assert!(found >= 8, "expected password fields, found {found}");
    }

    #[test]
    fn oidc_config_schema_allows_disabled_without_required_fields() {
        let schema = vaelway_config_json_schema();
        let oidc = &schema["$defs"]["OidcConfig"];
        let one_of = oidc["oneOf"].as_array().expect("OidcConfig oneOf");
        assert_eq!(one_of.len(), 2);
        assert_eq!(one_of[0]["properties"]["enabled"]["const"], json!(false));
        let required = one_of[1]["required"].as_array().expect("active required");
        for field in ["issuer", "client_id", "redirect_url", "cookie_secret"] {
            assert!(
                required.iter().any(|v| v == field),
                "active branch must require {field}: {required:?}"
            );
        }
        assert_eq!(
            one_of[1]["properties"]["cookie_secret"]["minLength"],
            json!(32)
        );
        assert_eq!(oidc["properties"]["cookie_secret"]["minLength"], json!(32));
        // Top level must not unconditionally require active fields.
        assert!(
            oidc.get("required").is_none(),
            "disabled OIDC must be valid"
        );
    }

    #[test]
    fn byte_size_fields_reference_config_byte_size() {
        let schema = vaelway_config_json_schema();
        assert_eq!(
            schema["$defs"]["CompressionConfig"]["properties"]["min_bytes"]["$ref"],
            json!("#/$defs/ConfigByteSize")
        );
        assert_eq!(
            schema["$defs"]["ProxyProtocolInboundConfig"]["properties"]["max_header_bytes"]["$ref"],
            json!("#/$defs/ConfigByteSize")
        );
        assert!(
            schema["$defs"]["Http3Config"]["properties"]["alt_svc_max_age"]["description"]
                .as_str()
                .is_some_and(|d| d.contains("seconds")),
            "alt_svc_max_age must state seconds"
        );
    }
}
