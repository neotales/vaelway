//! Core domain types, declarative configuration AST, validation, compiled runtime snapshots,
//! JSON Schema generation, and decoupled trait contracts for Vaelway.

pub mod config;
pub mod error;
pub mod schema;
pub mod snapshot;
pub mod traits;
pub mod types;

pub use config::{
    VaelwayConfig, host_matches_pattern, normalize_http_path, normalize_http_path_strict,
};
pub use error::{VaelwayError, ValidationIssue};
pub use schema::vaelway_config_json_schema;
pub use snapshot::RuntimeSnapshot;
pub use types::{ConfigByteSize, ConfigDuration, REDACTED_SENTINEL, SecretString};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use serde_json::json;

    use crate::config::{
        AcmeConfig, AdminConfig, AutoRollbackConfig, DashboardConfig, DockerProviderConfig,
        GlobalSecurityConfig, HttpRouteConfig, ListenerConfig, ListenerProtocol,
        ObservabilityConfig, ServiceConfig, SlotConfig, TcpServiceConfig, TlsConfig,
        UpstreamConfig, VaelwayConfig, normalize_http_path,
    };
    use crate::error::VaelwayError;
    use crate::schema::vaelway_config_json_schema;
    use crate::snapshot::RuntimeSnapshot;
    use crate::types::{ConfigByteSize, ConfigDuration, SecretString};

    #[test]
    fn secret_string_redacts_debug_display_and_json() {
        let from_str = SecretString::from("super-secret-token");
        let from_string = SecretString::from(String::from("another-secret"));
        let constructed = SecretString::new("third-secret");

        assert_eq!(from_str.expose(), "super-secret-token");
        assert_eq!(from_string.expose(), "another-secret");
        assert_eq!(constructed.expose(), "third-secret");

        assert_eq!(format!("{from_str:?}"), "SecretString(\"[REDACTED]\")");
        assert_eq!(format!("{from_str}"), "[REDACTED]");

        let json = serde_json::to_value(&from_str).expect("serialize secret");
        assert_eq!(json, json!("[REDACTED]"));

        let mut cfg = VaelwayConfig::default();
        cfg.admin.enabled = true;
        cfg.admin.bearer_tokens.push(from_str);
        cfg.acme.eab_hmac_key = Some(constructed);

        let redacted = cfg.redacted_json();
        let serialized = redacted.to_string();
        assert!(!serialized.contains("super-secret-token"));
        assert!(!serialized.contains("third-secret"));
        assert_eq!(redacted["admin"]["bearer_tokens"][0], "[REDACTED]");
        assert_eq!(redacted["acme"]["eab_hmac_key"], "[REDACTED]");
    }

    #[test]
    fn config_duration_parses_and_roundtrips() {
        let ms: ConfigDuration = serde_json::from_str("500").expect("integer ms");
        assert_eq!(ms.as_duration(), Duration::from_millis(500));
        assert_eq!(serde_json::to_value(ms).unwrap(), json!("500ms"));

        for (raw, expected, expected_out) in [
            ("\"500ms\"", Duration::from_millis(500), "500ms"),
            ("\"30s\"", Duration::from_secs(30), "30s"),
            ("\"2m\"", Duration::from_secs(120), "2m"),
            ("\"24h\"", Duration::from_hours(24), "1d"),
            ("\"7d\"", Duration::from_hours(168), "7d"),
            ("\"0s\"", Duration::ZERO, "0s"),
        ] {
            let parsed: ConfigDuration = serde_json::from_str(raw).expect(raw);
            assert_eq!(parsed.as_duration(), expected);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!(expected_out));
        }

        assert!(serde_json::from_str::<ConfigDuration>("-10").is_err());
        assert!(serde_json::from_str::<ConfigDuration>("\"10w\"").is_err());
        assert!(serde_json::from_str::<ConfigDuration>("\"\"").is_err());
    }

    #[test]
    fn config_byte_size_parses_and_roundtrips() {
        let raw_int: ConfigByteSize = serde_json::from_str("4096").expect("integer bytes");
        assert_eq!(raw_int.as_u64(), 4096);
        assert_eq!(serde_json::to_value(raw_int).unwrap(), json!("4kib"));

        for (raw, expected, expected_out) in [
            ("\"512b\"", 512_u64, "512b"),
            ("\"64kib\"", 64 * 1024, "64kib"),
            ("\"10mb\"", 10_000_000, "10mb"),
            ("\"1gb\"", 1_000_000_000, "1gb"),
            ("\"2gib\"", 2 * 1024 * 1024 * 1024, "2gib"),
        ] {
            let parsed: ConfigByteSize = serde_json::from_str(raw).expect(raw);
            assert_eq!(parsed.as_u64(), expected);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!(expected_out));
        }

        assert!(serde_json::from_str::<ConfigByteSize>("-1").is_err());
        assert!(serde_json::from_str::<ConfigByteSize>("\"10xb\"").is_err());
    }

    #[test]
    fn normalize_http_path_handles_dot_segments_and_slashes() {
        assert_eq!(normalize_http_path(""), "/");
        assert_eq!(normalize_http_path("/"), "/");
        assert_eq!(normalize_http_path("/api//v1///users/"), "/api/v1/users/");
        assert_eq!(normalize_http_path("/a/b/c/./../../g"), "/a/g");
        assert_eq!(normalize_http_path("/../../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_http_path("/api/%2e%2e/admin"), "/admin");
        assert_eq!(normalize_http_path("/api/%2E/v1"), "/api/v1");
        assert_eq!(normalize_http_path("/api/."), "/api/");
        assert_eq!(normalize_http_path("/api/.."), "/");
    }

    fn minimal_valid_config() -> VaelwayConfig {
        let mut cfg = VaelwayConfig::default();
        cfg.listeners.insert(
            "http".to_owned(),
            ListenerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            },
        );
        cfg.services.insert(
            "api".to_owned(),
            ServiceConfig {
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:9001".to_owned(),
                    weight: 1,
                    max_conns: None,
                }],
                ..ServiceConfig::default()
            },
        );
        cfg.routes.insert(
            "api_route".to_owned(),
            HttpRouteConfig {
                hosts: vec!["api.example.com".to_owned()],
                paths: vec!["/api/{*rest}".to_owned()],
                service: "api".to_owned(),
                ..HttpRouteConfig::for_service("api")
            },
        );
        cfg
    }

    #[test]
    fn validate_accepts_minimal_config_and_rejects_broken_references() {
        let cfg = minimal_valid_config();
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.version = 2;
        bad.routes.get_mut("api_route").unwrap().service = "missing".to_owned();
        let issues = bad.validate().expect_err("should fail validation");
        assert!(issues.iter().any(|i| i.path == "version"));
        assert!(issues.iter().any(|i| i.path == "routes.api_route.service"));
    }

    #[test]
    fn validate_enforces_slot_weights_tcp_listeners_acme_and_rollback_bounds() {
        let mut cfg = minimal_valid_config();

        // Slot weights exceeding 100 and empty upstreams on weighted slot
        let svc = cfg.services.get_mut("api").unwrap();
        svc.upstreams.clear();
        svc.slots.insert(
            "blue".to_owned(),
            SlotConfig {
                weight: 70,
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:8081".to_owned(),
                    weight: 1,
                    max_conns: None,
                }],
            },
        );
        svc.slots.insert(
            "green".to_owned(),
            SlotConfig {
                weight: 40,
                upstreams: Vec::new(),
            },
        );
        svc.auto_rollback = Some(AutoRollbackConfig {
            enabled: true,
            error_rate_threshold: 1.5,
            ..AutoRollbackConfig::default()
        });

        // TCP service pointing at an Http listener
        cfg.tcp_services.insert(
            "pg".to_owned(),
            TcpServiceConfig {
                listener: "http".to_owned(),
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:5432".to_owned(),
                    weight: 1,
                    max_conns: None,
                }],
                ..TcpServiceConfig::default()
            },
        );

        // ACME enabled without email and tos
        cfg.acme.enabled = true;

        let issues = cfg.validate().expect_err("expected validation errors");
        assert!(issues.iter().any(|i| i.path == "services.api.slots"));
        assert!(
            issues
                .iter()
                .any(|i| i.path == "services.api.slots.green.upstreams")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.path == "services.api.auto_rollback.error_rate_threshold")
        );
        assert!(issues.iter().any(|i| i.path == "tcp_services.pg.listener"));
        assert!(issues.iter().any(|i| i.path == "acme.email"));
        assert!(issues.iter().any(|i| i.path == "acme.agree_tos"));
    }

    #[test]
    fn validate_admin_non_loopback_requires_auth_or_explicit_insecure_flag() {
        let mut cfg = minimal_valid_config();
        cfg.admin.enabled = true;
        cfg.admin.bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090);

        let issues = cfg
            .validate()
            .expect_err("non-loopback without auth must fail");
        assert!(issues.iter().any(|i| i.path == "admin.bind"));

        // Passing bearer token permits non-loopback bind
        let mut with_token = cfg.clone();
        with_token
            .admin
            .bearer_tokens
            .push(SecretString::new("token-123"));
        assert!(with_token.validate().is_ok());

        // Passing allow_insecure_no_auth permits non-loopback bind
        let mut with_opt_out = cfg.clone();
        with_opt_out.admin.allow_insecure_no_auth = true;
        assert!(with_opt_out.validate().is_ok());

        // Loopback bind without auth is allowed
        cfg.admin.bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn runtime_snapshot_compile_applies_authoritative_weights_and_sorts_hosts() {
        let mut cfg = minimal_valid_config();
        let svc = cfg.services.get_mut("api").unwrap();
        svc.upstreams.clear();
        svc.slots.insert(
            "blue".to_owned(),
            SlotConfig {
                weight: 100,
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:8081".to_owned(),
                    weight: 1,
                    max_conns: None,
                }],
            },
        );
        svc.slots.insert(
            "green".to_owned(),
            SlotConfig {
                weight: 0,
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:8082".to_owned(),
                    weight: 1,
                    max_conns: None,
                }],
            },
        );

        cfg.routes.insert(
            "wildcard_short".to_owned(),
            HttpRouteConfig {
                hosts: vec!["*.example.com".to_owned()],
                priority: 10,
                ..HttpRouteConfig::for_service("api")
            },
        );
        cfg.routes.insert(
            "wildcard_long".to_owned(),
            HttpRouteConfig {
                hosts: vec!["*.v1.api.example.com".to_owned()],
                priority: 20,
                ..HttpRouteConfig::for_service("api")
            },
        );

        let mut weights = BTreeMap::new();
        let mut api_weights = BTreeMap::new();
        api_weights.insert("blue".to_owned(), 20);
        api_weights.insert("green".to_owned(), 80);
        weights.insert("api".to_owned(), api_weights);

        let snap = RuntimeSnapshot::compile("rev-0001", 3, cfg.clone(), &weights)
            .expect("compile snapshot");
        assert_eq!(snap.revision_id, "rev-0001");
        assert_eq!(snap.generation, 3);

        let compiled_api = &snap.services["api"];
        assert_eq!(compiled_api.slots["blue"].weight, 20);
        assert_eq!(compiled_api.slots["green"].weight, 80);
        assert_eq!(compiled_api.slots["blue"].generation, 3);

        assert!(snap.http_hosts.exact.contains_key("api.example.com"));
        assert_eq!(snap.http_hosts.wildcards[0].0, "*.v1.api.example.com");
        assert_eq!(snap.http_hosts.wildcards[1].0, "*.example.com");

        // Invalid authoritative weight sum > 100 must fail
        let mut bad_weights = BTreeMap::new();
        let mut bad_api = BTreeMap::new();
        bad_api.insert("blue".to_owned(), 60);
        bad_api.insert("green".to_owned(), 60);
        bad_weights.insert("api".to_owned(), bad_api);

        let err = RuntimeSnapshot::compile("rev-0002", 4, cfg, &bad_weights)
            .expect_err("weight sum > 100 should error");
        assert!(matches!(err, VaelwayError::Validation(_)));
    }

    #[test]
    fn json_schema_covers_all_config_fields() {
        let schema = vaelway_config_json_schema();
        assert_eq!(
            schema["$schema"],
            json!("https://json-schema.org/draft/2020-12/schema")
        );

        let cfg_value = serde_json::to_value(VaelwayConfig::default()).unwrap();
        let cfg_keys = cfg_value.as_object().unwrap();
        let schema_props = schema["properties"].as_object().unwrap();
        for key in cfg_keys.keys() {
            assert!(
                schema_props.contains_key(key),
                "top-level config key '{key}' missing from JSON Schema properties"
            );
        }

        let defs = schema["$defs"].as_object().unwrap();
        let struct_checks: [(&str, serde_json::Value); 11] = [
            (
                "ListenerConfig",
                serde_json::to_value(ListenerConfig::default()).unwrap(),
            ),
            (
                "HttpRouteConfig",
                serde_json::to_value(HttpRouteConfig::default()).unwrap(),
            ),
            (
                "ServiceConfig",
                serde_json::to_value(ServiceConfig::default()).unwrap(),
            ),
            (
                "TcpServiceConfig",
                serde_json::to_value(TcpServiceConfig::default()).unwrap(),
            ),
            (
                "TlsConfig",
                serde_json::to_value(TlsConfig::default()).unwrap(),
            ),
            (
                "AcmeConfig",
                serde_json::to_value(AcmeConfig::default()).unwrap(),
            ),
            (
                "AdminConfig",
                serde_json::to_value(AdminConfig::default()).unwrap(),
            ),
            (
                "DashboardConfig",
                serde_json::to_value(DashboardConfig::default()).unwrap(),
            ),
            (
                "DockerProviderConfig",
                serde_json::to_value(DockerProviderConfig::default()).unwrap(),
            ),
            (
                "ObservabilityConfig",
                serde_json::to_value(ObservabilityConfig::default()).unwrap(),
            ),
            (
                "GlobalSecurityConfig",
                serde_json::to_value(GlobalSecurityConfig::default()).unwrap(),
            ),
        ];

        for (def_name, sample) in struct_checks {
            let def_props = defs[def_name]["properties"]
                .as_object()
                .unwrap_or_else(|| panic!("missing $defs.{def_name}.properties"));
            for key in sample.as_object().unwrap().keys() {
                assert!(
                    def_props.contains_key(key),
                    "key '{key}' of {def_name} missing from schema $defs.{def_name}.properties"
                );
            }
        }
    }
}
