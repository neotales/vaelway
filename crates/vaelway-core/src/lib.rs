//! Core domain types, declarative configuration AST, validation, compiled runtime snapshots,
//! JSON Schema generation, and decoupled trait contracts for Vaelway.

pub mod config;
pub mod error;
pub mod ip_lists;
pub mod ip_matcher;
pub mod schema;
pub mod snapshot;
pub mod traits;
pub mod types;

pub use config::{
    VaelwayConfig, host_matches_pattern, normalize_http_path, normalize_http_path_strict,
};
pub use error::{VaelwayError, ValidationIssue};
pub use ipnet;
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
        AcmeConfig, AdminConfig, AutoRollbackConfig, CompressionAlgorithm, CompressionConfig,
        CorsConfig, DashboardConfig, DockerProviderConfig, FileServerConfig, GlobalSecurityConfig,
        HttpRouteConfig, IpFilterConfig, IpListConfig, JwtAuthConfig, ListenerConfig,
        ListenerProtocol, ObservabilityConfig, OidcConfig, OnDemandTlsConfig, ServiceConfig,
        SlotConfig, StaticRedirectConfig, StaticResponseConfig, TcpServiceConfig, TlsConfig,
        TrafficMirrorConfig, TrustedProxyAuthConfig, UpstreamConfig, VaelwayConfig,
        normalize_http_path,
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
    #[expect(
        clippy::too_many_lines,
        reason = "OIDC validation and secret lifecycle coverage"
    )]
    fn oidc_validation_and_secret_lifecycle() {
        fn oidc() -> OidcConfig {
            OidcConfig {
                issuer: "https://idp.example.com".to_owned(),
                client_id: "app".to_owned(),
                client_secret: Some(SecretString::new("client-secret")),
                redirect_url: "https://app.example.com/__vaelway/oidc/callback".to_owned(),
                cookie_secret: SecretString::new("0123456789abcdef0123456789abcdef"),
                ..OidcConfig::default()
            }
        }
        let mut cfg = minimal_valid_config();
        cfg.routes.get_mut("api_route").unwrap().oidc = Some(oidc());
        assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());

        // Short cookie secret, HTTP issuer without opt-in, missing openid scope.
        let mut bad = cfg.clone();
        let o = bad
            .routes
            .get_mut("api_route")
            .unwrap()
            .oidc
            .as_mut()
            .unwrap();
        o.cookie_secret = SecretString::new("short");
        o.issuer = "http://idp.example.com".to_owned();
        o.scopes = vec!["profile".to_owned()];
        let issues = bad.validate().unwrap_err();
        assert!(
            issues
                .iter()
                .any(|i| i.path.ends_with("oidc.cookie_secret")),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.path.ends_with("oidc.issuer")),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.path.ends_with("oidc.scopes")),
            "{issues:?}"
        );

        // [REDACTED] rejected as a credential.
        let mut bad2 = cfg.clone();
        bad2.routes
            .get_mut("api_route")
            .unwrap()
            .oidc
            .as_mut()
            .unwrap()
            .client_secret = Some(SecretString::new("[REDACTED]"));
        assert!(
            bad2.validate()
                .unwrap_err()
                .iter()
                .any(|i| i.path.ends_with("oidc.client_secret"))
        );

        // [REDACTED] rejected on OIDC secrets even when disabled (route + admin).
        {
            let mut disabled = cfg.clone();
            let o = disabled
                .routes
                .get_mut("api_route")
                .unwrap()
                .oidc
                .as_mut()
                .unwrap();
            o.enabled = false;
            o.cookie_secret = SecretString::new("[REDACTED]");
            assert!(
                disabled
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|i| i.path.ends_with("oidc.cookie_secret")),
                "disabled route redacted cookie_secret"
            );
            let mut disabled2 = cfg.clone();
            let o2 = disabled2
                .routes
                .get_mut("api_route")
                .unwrap()
                .oidc
                .as_mut()
                .unwrap();
            o2.enabled = false;
            o2.client_secret = Some(SecretString::new("[REDACTED]"));
            assert!(
                disabled2
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|i| i.path.ends_with("oidc.client_secret")),
                "disabled route redacted client_secret"
            );
            // validate_auth_settings on AdminConfig runs full OIDC validation when enabled.
            let mut admin = AdminConfig::default();
            let mut ao = oidc();
            ao.redirect_url = "https://admin.example.com/api/v1/auth/oidc/callback".to_owned();
            ao.cookie_secret = SecretString::new("short");
            admin.oidc = Some(ao);
            assert!(
                admin
                    .validate_auth_settings()
                    .unwrap_err()
                    .iter()
                    .any(|i| i.path == "admin.oidc.cookie_secret"),
                "validate_auth_settings oidc"
            );
            let mut admin2 = AdminConfig::default();
            let mut ao2 = oidc();
            ao2.enabled = false;
            ao2.cookie_secret = SecretString::new("[REDACTED]");
            admin2.oidc = Some(ao2);
            // Full validate() rejects disabled-admin redacted cookie_secret too.
            let mut all = minimal_valid_config();
            all.admin.oidc = admin2.oidc.clone();
            assert!(
                all.validate()
                    .unwrap_err()
                    .iter()
                    .any(|i| i.path == "admin.oidc.cookie_secret"),
                "disabled admin redacted"
            );
        }

        // Env resolution + redacted preserve roundtrip.
        let mut env_cfg = cfg.clone();
        env_cfg
            .routes
            .get_mut("api_route")
            .unwrap()
            .oidc
            .as_mut()
            .unwrap()
            .client_secret = Some(SecretString::new("${OIDC_CLIENT_SECRET}"));
        env_cfg
            .resolve_secret_env_vars(|k| (k == "OIDC_CLIENT_SECRET").then(|| "resolved".to_owned()))
            .unwrap();
        assert_eq!(
            env_cfg.routes["api_route"]
                .oidc
                .as_ref()
                .unwrap()
                .client_secret
                .as_ref()
                .unwrap()
                .expose(),
            "resolved"
        );
        let mut restored: VaelwayConfig = serde_json::from_value(cfg.redacted_json()).unwrap();
        assert!(restored.validate().is_err());
        restored.preserve_redacted_secrets_from(&cfg);
        assert!(restored.validate().is_ok(), "{:?}", restored.validate());

        // Admin OIDC satisfies non-loopback auth; wrong redirect path rejected.
        let mut admin_cfg = minimal_valid_config();
        admin_cfg.admin.enabled = true;
        admin_cfg.admin.bind = "0.0.0.0:9090".parse().unwrap();
        let mut admin_oidc = oidc();
        admin_oidc.redirect_url = "https://admin.example.com/api/v1/auth/oidc/callback".to_owned();
        admin_cfg.admin.oidc = Some(admin_oidc);
        assert!(admin_cfg.validate().is_ok(), "{:?}", admin_cfg.validate());
        admin_cfg.admin.oidc.as_mut().unwrap().redirect_url =
            "https://admin.example.com/api/v1/status".to_owned();
        assert!(
            admin_cfg
                .validate()
                .unwrap_err()
                .iter()
                .any(|i| i.path == "admin.oidc.redirect_url")
        );
    }

    #[test]
    fn mirror_validation_enforces_service_slot_and_bounds() {
        let mut cfg = minimal_valid_config();
        let svc = cfg.services.get_mut("api").unwrap();
        svc.upstreams.clear();
        svc.slots.insert(
            "blue".to_owned(),
            SlotConfig {
                weight: 100,
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:9001".to_owned(),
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
                    address: "127.0.0.1:9002".to_owned(),
                    weight: 1,
                    max_conns: None,
                }],
            },
        );
        let mirror = TrafficMirrorConfig {
            service: "api".to_owned(),
            slot: Some("green".to_owned()),
            strip_headers: vec!["Authorization".to_owned(), "Cookie".to_owned()],
            ..TrafficMirrorConfig::default()
        };
        cfg.routes.get_mut("api_route").unwrap().mirror = Some(mirror.clone());
        // A weight-0 staged slot is explicitly accepted.
        assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());

        let rejected = |mutate: &dyn Fn(&mut TrafficMirrorConfig)| {
            let mut bad = cfg.clone();
            mutate(
                bad.routes
                    .get_mut("api_route")
                    .unwrap()
                    .mirror
                    .as_mut()
                    .unwrap(),
            );
            bad.validate().is_err()
        };
        assert!(rejected(&|m| m.service = "missing".to_owned()));
        assert!(rejected(&|m| m.slot = Some("purple".to_owned())));
        assert!(rejected(&|m| m.percentage = f64::NAN));
        assert!(rejected(&|m| m.percentage = -1.0));
        assert!(rejected(&|m| m.percentage = 101.0));
        assert!(rejected(&|m| m.max_in_flight = 0));
        assert!(rejected(&|m| m.max_in_flight = 65_537));
        assert!(rejected(&|m| m.timeout = ConfigDuration::from_millis(0)));
        assert!(rejected(&|m| {
            m.strip_headers = vec!["Bad Header".to_owned()];
        }));
        assert!(rejected(&|m| m.strip_headers = vec![String::new()]));

        // Mirror on a non-service (respond) route is rejected.
        let mut edge = cfg.clone();
        let mut route = HttpRouteConfig::for_service("");
        route.service = String::new();
        route.respond = Some(StaticResponseConfig::default());
        route.mirror = Some(mirror);
        edge.routes.insert("edge".to_owned(), route);
        let issues = edge.validate().expect_err("respond mirror must fail");
        assert!(
            issues.iter().any(|i| i.path == "routes.edge.mirror"),
            "{issues:?}"
        );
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
    fn jwt_auth_validation_covers_algorithms_url_and_refresh() {
        use crate::config::JwtAlgorithm;
        use crate::types::ConfigDuration as CD;

        fn with_jwt(mutate: impl FnOnce(&mut JwtAuthConfig)) -> VaelwayConfig {
            let mut cfg = minimal_valid_config();
            let mut jwt = JwtAuthConfig {
                jwks_json: Some(r#"{"keys":[]}"#.to_owned()),
                ..JwtAuthConfig::default()
            };
            mutate(&mut jwt);
            cfg.routes.get_mut("api_route").unwrap().jwt_auth = Some(jwt);
            cfg
        }

        // Case-insensitive aliases deserialize to the canonical variants.
        for (raw, expected) in [
            ("EdDSA", JwtAlgorithm::EdDsa),
            ("eddsa", JwtAlgorithm::EdDsa),
            ("EDDSA", JwtAlgorithm::EdDsa),
            ("es256", JwtAlgorithm::Es256),
            ("ES384", JwtAlgorithm::Es384),
            ("rs256", JwtAlgorithm::Rs256),
        ] {
            let parsed: JwtAlgorithm = serde_json::from_value(json!(raw)).unwrap();
            assert_eq!(parsed, expected, "{raw}");
        }
        assert!(serde_json::from_value::<JwtAlgorithm>(json!("HS256")).is_err());
        assert!(serde_json::from_value::<JwtAlgorithm>(json!("none")).is_err());

        assert!(with_jwt(|_| {}).validate().is_ok());
        assert!(
            with_jwt(|j| j.allowed_algorithms = Vec::new())
                .validate()
                .is_err()
        );
        assert!(
            with_jwt(|j| {
                j.allowed_algorithms = vec![JwtAlgorithm::Rs256, JwtAlgorithm::Rs256];
            })
            .validate()
            .is_err()
        );
        assert!(
            with_jwt(|j| j.allowed_algorithms = vec![JwtAlgorithm::Rs256])
                .validate()
                .is_ok()
        );

        // http:// JWKS URL requires the insecure opt-in; https:// does not.
        assert!(
            with_jwt(|j| {
                j.jwks_json = None;
                j.jwks_url = Some("http://idp.example.test/jwks.json".to_owned());
            })
            .validate()
            .is_err()
        );
        assert!(
            with_jwt(|j| {
                j.jwks_json = None;
                j.jwks_url = Some("http://idp.example.test/jwks.json".to_owned());
                j.allow_insecure_http = true;
            })
            .validate()
            .is_ok()
        );
        assert!(
            with_jwt(|j| {
                j.jwks_json = None;
                j.jwks_url = Some("https://idp.example.test/jwks.json".to_owned());
            })
            .validate()
            .is_ok()
        );
        assert!(
            with_jwt(|j| {
                j.jwks_url = Some("https://idp.example.test/jwks.json".to_owned());
                j.jwks_min_refresh_interval = CD::from_secs(0);
            })
            .validate()
            .is_err()
        );
        assert!(
            with_jwt(|j| {
                j.jwks_url = Some("https://idp.example.test/jwks.json".to_owned());
                j.jwks_refresh = CD::from_secs(0);
            })
            .validate()
            .is_err()
        );
        assert!(
            with_jwt(|j| j.jwks_json = Some(r#"{"nope":[]}"#.to_owned()))
                .validate()
                .is_err()
        );

        // admin.jwt gets the same validation.
        let mut cfg = minimal_valid_config();
        cfg.admin.jwt = Some(JwtAuthConfig {
            jwks_url: Some("http://idp.example.test/jwks.json".to_owned()),
            ..JwtAuthConfig::default()
        });
        assert!(cfg.validate().is_err());
        cfg.admin.jwt.as_mut().unwrap().allow_insecure_http = true;
        assert!(cfg.validate().is_ok(), "{:?}", cfg.validate().err());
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
    #[expect(
        clippy::too_many_lines,
        reason = "declarative schema field enumeration"
    )]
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
        let struct_checks: [(&str, serde_json::Value); 21] = [
            (
                "ListenerConfig",
                serde_json::to_value(ListenerConfig::default()).unwrap(),
            ),
            (
                "HttpRouteConfig",
                serde_json::to_value(HttpRouteConfig::default()).unwrap(),
            ),
            (
                "FileServerConfig",
                serde_json::to_value(FileServerConfig::default()).unwrap(),
            ),
            (
                "CorsConfig",
                serde_json::to_value(CorsConfig::default()).unwrap(),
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
            (
                "IpFilterConfig",
                serde_json::to_value(IpFilterConfig::default()).unwrap(),
            ),
            (
                "TrustedProxyAuthConfig",
                serde_json::to_value(TrustedProxyAuthConfig::default()).unwrap(),
            ),
            (
                "CompressionConfig",
                serde_json::to_value(CompressionConfig::default()).unwrap(),
            ),
            (
                "TrafficMirrorConfig",
                serde_json::to_value(TrafficMirrorConfig::default()).unwrap(),
            ),
            (
                "JwtAuthConfig",
                serde_json::to_value(JwtAuthConfig::default()).unwrap(),
            ),
            (
                "OidcConfig",
                serde_json::to_value(OidcConfig::default()).unwrap(),
            ),
            (
                "OnDemandTlsConfig",
                serde_json::to_value(OnDemandTlsConfig::default()).unwrap(),
            ),
            (
                "Http3Config",
                serde_json::to_value(crate::config::Http3Config::default()).unwrap(),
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

    #[test]
    fn http3_validation_rejects_non_https_proxy_and_bad_limits() {
        fn https_listener() -> ListenerConfig {
            ListenerConfig {
                protocol: ListenerProtocol::Https,
                tls: true,
                http3: Some(crate::config::Http3Config::default()),
                ..ListenerConfig::default()
            }
        }
        fn cfg_with(listener: ListenerConfig) -> VaelwayConfig {
            let mut cfg = VaelwayConfig::default();
            cfg.listeners.insert("web".into(), listener);
            cfg
        }
        fn paths(cfg: &VaelwayConfig) -> Vec<String> {
            cfg.validate()
                .err()
                .map_or_default(|issues| issues.iter().map(|i| i.path.clone()).collect())
        }
        assert!(cfg_with(https_listener()).validate().is_ok());

        // http3 on Http listener rejected.
        let mut l = https_listener();
        l.protocol = ListenerProtocol::Http;
        assert!(
            paths(&cfg_with(l.clone()))
                .iter()
                .any(|p| p.contains("http3")),
            "{:?}",
            cfg_with(l).validate()
        );
        // http3 on Tcp listener rejected.
        let mut l = https_listener();
        l.protocol = ListenerProtocol::Tcp;
        assert!(paths(&cfg_with(l)).iter().any(|p| p.contains("http3")));
        // tls = false rejected.
        let mut l = https_listener();
        l.tls = false;
        assert!(paths(&cfg_with(l)).iter().any(|p| p.contains("http3")));
        // http3 + proxy_protocol rejected.
        let mut l = https_listener();
        l.proxy_protocol.enabled = true;
        l.proxy_protocol.trusted_cidrs = vec!["127.0.0.1/32".parse().unwrap()];
        assert!(
            paths(&cfg_with(l.clone()))
                .iter()
                .any(|p| p == "listeners.web.http3"),
            "{:?}",
            paths(&cfg_with(l))
        );
        // max_concurrent_bidi_streams = 0 rejected.
        let mut l = https_listener();
        l.http3.as_mut().unwrap().max_concurrent_bidi_streams = 0;
        assert!(
            paths(&cfg_with(l))
                .iter()
                .any(|p| p.contains("max_concurrent_bidi_streams"))
        );
        // Duplicate UDP bind across listeners rejected.
        let mut cfg = VaelwayConfig::default();
        let udp: SocketAddr = "127.0.0.1:443".parse().unwrap();
        for name in ["a", "b"] {
            let mut l = https_listener();
            l.http3.as_mut().unwrap().udp_bind = Some(udp);
            l.bind = if name == "a" {
                "127.0.0.1:8443".parse().unwrap()
            } else {
                "127.0.0.1:9443".parse().unwrap()
            };
            cfg.listeners.insert(name.into(), l);
        }
        assert!(
            paths(&cfg).iter().any(|p| p.contains("http3.udp_bind")),
            "{:?}",
            paths(&cfg)
        );
        // Defaults: explicit http3 block defaults enabled=true.
        let parsed: crate::config::Http3Config = serde_json::from_str("{}").unwrap();
        assert!(parsed.enabled && parsed.advertise_alt_svc);
        assert_eq!(parsed.alt_svc_max_age, 86_400);
        assert_eq!(parsed.max_concurrent_bidi_streams, 100);
        assert_eq!(parsed.max_incoming, 4096);
        assert_eq!(parsed.max_header_list_size.as_u64(), 65_536);
        for size in [0_u64, 512, 1_048_577] {
            let mut l = https_listener();
            l.http3.as_mut().unwrap().max_header_list_size = ConfigByteSize::from_bytes(size);
            assert!(
                paths(&cfg_with(l))
                    .iter()
                    .any(|p| p.contains("max_header_list_size")),
                "size {size} must be rejected"
            );
        }
        let mut l = https_listener();
        l.http3.as_mut().unwrap().max_header_list_size = ConfigByteSize::from_bytes(1024);
        assert!(cfg_with(l).validate().is_ok());
    }

    #[test]
    fn inline_ip_lists_reject_wide_ipv6_catch_all_unless_allowed() {
        for cidr in ["::/95", "::ffff:0:0/95", "::/1"] {
            let mut cfg = VaelwayConfig::default();
            cfg.ip_lists.insert(
                "feed".into(),
                crate::config::IpListConfig::Inline {
                    cidrs: vec![cidr.parse().unwrap()],
                    allow_catch_all: false,
                },
            );
            let issues = cfg.validate().unwrap_err();
            assert!(
                issues.iter().any(|i| i.path.contains("ip_lists.feed")),
                "{cidr}: {issues:?}"
            );
            cfg.ip_lists.insert(
                "feed".into(),
                crate::config::IpListConfig::Inline {
                    cidrs: vec![cidr.parse().unwrap()],
                    allow_catch_all: true,
                },
            );
            assert!(cfg.validate().is_ok(), "{cidr} with opt-in");
        }
    }

    #[test]
    fn on_demand_validation_requires_issuer_guard_and_secure_ask() {
        fn paths(cfg: &VaelwayConfig) -> Vec<String> {
            cfg.validate()
                .err()
                .map_or_default(|issues| issues.iter().map(|i| i.path.clone()).collect())
        }
        // Enabled without ACME or Dev CA.
        let mut cfg = VaelwayConfig::default();
        cfg.acme.on_demand = Some(OnDemandTlsConfig {
            enabled: true,
            ask_url: Some("https://ask.example.com/check".into()),
            ..Default::default()
        });
        assert!(
            paths(&cfg).iter().any(|p| p == "acme.on_demand"),
            "{:?}",
            cfg.validate()
        );
        // Dev CA issuer suffices.
        cfg.tls.dev_ca.enabled = true;
        assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());
        // No ask_url and no suffixes: unbounded issuance rejected.
        let mut cfg2 = cfg.clone();
        cfg2.acme.on_demand.as_mut().unwrap().ask_url = None;
        assert_ne!(paths(&cfg2), Vec::<String>::new());
        // HTTP ask rejected unless allow_insecure_http.
        let mut cfg3 = cfg.clone();
        cfg3.acme.on_demand.as_mut().unwrap().ask_url = Some("http://127.0.0.1:9000/ask".into());
        assert!(
            paths(&cfg3).iter().any(|p| p == "acme.on_demand.ask_url"),
            "{:?}",
            cfg3.validate()
        );
        cfg3.acme.on_demand.as_mut().unwrap().allow_insecure_http = true;
        assert!(cfg3.validate().is_ok(), "{:?}", cfg3.validate());
        // Invalid suffix (wildcard / empty label).
        let mut cfg4 = cfg.clone();
        cfg4.acme
            .on_demand
            .as_mut()
            .unwrap()
            .allowed_domain_suffixes = vec!["*.example.com".into(), "a..example.com".into()];
        assert!(
            paths(&cfg4)
                .iter()
                .filter(|p| p.starts_with("acme.on_demand.allowed_domain_suffixes"))
                .count()
                >= 2,
            "{:?}",
            cfg4.validate()
        );
        // Defaults: disabled and None on AcmeConfig.
        assert!(VaelwayConfig::default().acme.on_demand.is_none());
        let od = OnDemandTlsConfig::default();
        assert!(od.enabled && od.allow_private_ips && od.max_certificates == 10_000);
    }

    #[test]
    fn ip_lists_validation_references_and_secrets_work() {
        let mut cfg = minimal_valid_config();
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_owned(),
            SecretString::new("Bearer ${FEED_TOKEN}"),
        );
        cfg.ip_lists.insert(
            "remote_feed".to_owned(),
            IpListConfig::Http {
                url: "https://lists.example.org/ips.txt".to_owned(),
                interval: ConfigDuration::from_secs(900),
                timeout: ConfigDuration::from_secs(30),
                headers,
                allow_insecure_http: false,
                allow_private_ips: false,
                max_bytes: ConfigByteSize::from_bytes(8 * 1024 * 1024),
                max_entries: 1000,
                min_entries: 1,
                max_stale: ConfigDuration::from_secs(86_400),
                allow_catch_all: false,
            },
        );
        cfg.security.trusted_proxies_lists = vec!["remote_feed".to_owned()];
        cfg.security.ip_filter = Some(IpFilterConfig {
            deny_lists: vec!["remote_feed".to_owned()],
            ..IpFilterConfig::default()
        });
        cfg.admin.trusted_proxy = Some(TrustedProxyAuthConfig {
            enabled: true,
            trusted_lists: vec!["remote_feed".to_owned()],
            ..TrustedProxyAuthConfig::default()
        });

        cfg.resolve_secret_env_vars(|k| (k == "FEED_TOKEN").then(|| "secret-val".to_owned()))
            .unwrap();
        assert!(cfg.validate().is_ok());

        // Redact & preserve roundtrip
        let redacted_json = cfg.redacted_json();
        assert_eq!(
            redacted_json["ip_lists"]["remote_feed"]["headers"]["Authorization"],
            "[REDACTED]"
        );
        let mut restored: VaelwayConfig = serde_json::from_value(redacted_json).unwrap();
        assert!(restored.validate().is_err());
        restored.preserve_redacted_secrets_from(&cfg);
        assert!(restored.validate().is_ok());

        // Reject unsafe list name, undefined reference, insecure http URL, inline /0
        let mut bad = cfg.clone();
        bad.ip_lists.insert(
            "../bad".to_owned(),
            IpListConfig::Inline {
                cidrs: vec!["0.0.0.0/0".parse().unwrap()],
                allow_catch_all: false,
            },
        );
        bad.ip_lists.insert(
            "http_plain".to_owned(),
            IpListConfig::Http {
                url: "http://lists.example.org/plain.txt".to_owned(),
                interval: ConfigDuration::from_secs(60),
                timeout: ConfigDuration::from_secs(10),
                headers: BTreeMap::new(),
                allow_insecure_http: false,
                allow_private_ips: false,
                max_bytes: ConfigByteSize::from_bytes(1024),
                max_entries: 10,
                min_entries: 20,
                max_stale: ConfigDuration::from_secs(60),
                allow_catch_all: false,
            },
        );
        bad.routes.get_mut("api_route").unwrap().ip_filter = Some(IpFilterConfig {
            allow_lists: vec!["missing_list".to_owned()],
            ..IpFilterConfig::default()
        });
        let issues = bad.validate().expect_err("expected validation errors");
        assert!(issues.iter().any(|i| i.path == "ip_lists.../bad"));
        assert!(issues.iter().any(|i| i.path == "ip_lists.../bad.cidrs"));
        assert!(issues.iter().any(|i| i.path == "ip_lists.http_plain.url"));
        assert!(
            issues
                .iter()
                .any(|i| i.path == "ip_lists.http_plain.min_entries")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.api_route.ip_filter.allow_lists[0]")
        );
    }

    #[test]
    fn ip_lists_reject_mapped_catch_all_and_zero_api_default_ttl() {
        let mut cfg = VaelwayConfig::default();
        cfg.ip_lists.insert(
            "mapped_all".to_owned(),
            IpListConfig::Inline {
                cidrs: vec!["::ffff:0.0.0.0/96".parse().unwrap()],
                allow_catch_all: false,
            },
        );
        cfg.ip_lists.insert(
            "api_zero_ttl".to_owned(),
            IpListConfig::Api {
                max_entries: 10,
                default_ttl: Some(ConfigDuration::from_secs(0)),
                allow_catch_all: false,
            },
        );
        let issues = cfg.validate().expect_err("expected validation errors");
        assert!(issues.iter().any(|i| i.path == "ip_lists.mapped_all.cidrs"));
        assert!(
            issues
                .iter()
                .any(|i| i.path == "ip_lists.api_zero_ttl.default_ttl")
        );
    }

    #[test]
    fn cors_validation_enforces_fetch_spec_and_origin_syntax() {
        let mut ok_cfg = minimal_valid_config();
        ok_cfg.routes.get_mut("api_route").unwrap().cors = Some(CorsConfig {
            allow_origins: vec![
                "https://app.example.com".to_owned(),
                "https://*.example.com".to_owned(),
                "http://localhost:3000".to_owned(),
            ],
            allow_headers: vec!["Authorization".to_owned(), "Content-Type".to_owned()],
            expose_headers: vec!["X-Request-Id".to_owned()],
            allow_credentials: true,
            max_age: Some(ConfigDuration::from_secs(3600)),
            ..CorsConfig::default()
        });
        assert!(ok_cfg.validate().is_ok());

        let mut bad_creds_origin = minimal_valid_config();
        bad_creds_origin.routes.get_mut("api_route").unwrap().cors = Some(CorsConfig {
            allow_origins: vec!["*".to_owned()],
            allow_credentials: true,
            ..CorsConfig::default()
        });
        let issues = bad_creds_origin
            .validate()
            .expect_err("wildcard origin + credentials must fail");
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.api_route.cors.allow_origins")
        );

        let mut bad_creds_headers = minimal_valid_config();
        bad_creds_headers.routes.get_mut("api_route").unwrap().cors = Some(CorsConfig {
            allow_origins: vec!["https://app.example.com".to_owned()],
            allow_headers: vec!["*".to_owned()],
            allow_credentials: true,
            ..CorsConfig::default()
        });
        let issues = bad_creds_headers
            .validate()
            .expect_err("wildcard headers + credentials must fail");
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.api_route.cors.allow_headers")
        );

        let mut bad_origins = minimal_valid_config();
        bad_origins.routes.get_mut("api_route").unwrap().cors = Some(CorsConfig {
            allow_origins: vec![
                "https://example.com/path".to_owned(),
                "https://*".to_owned(),
                "https://a.*.example.com".to_owned(),
                "ftp://example.com".to_owned(),
                "https://*.com".to_owned(),
                "https://user@example.com".to_owned(),
            ],
            ..CorsConfig::default()
        });
        let issues = bad_origins
            .validate()
            .expect_err("invalid origin patterns must fail");
        for idx in 0..6 {
            let expected = format!("routes.api_route.cors.allow_origins[{idx}]");
            assert!(
                issues.iter().any(|i| i.path == expected),
                "missing issue for {expected}: {issues:?}"
            );
        }

        // Disabled CORS block skips validation even with empty allow_origins.
        let mut disabled = minimal_valid_config();
        disabled.routes.get_mut("api_route").unwrap().cors = Some(CorsConfig {
            enabled: false,
            ..CorsConfig::default()
        });
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn compression_validation_enforces_levels_and_algorithms() {
        let mut ok_cfg = minimal_valid_config();
        ok_cfg.routes.get_mut("api_route").unwrap().compression = Some(CompressionConfig {
            algorithms: vec![CompressionAlgorithm::Gzip],
            exclude_content_types: vec!["application/json".to_owned()],
            ..CompressionConfig::default()
        });
        ok_cfg.security.compression = Some(CompressionConfig::default());
        assert!(ok_cfg.validate().is_ok());

        for (mutate, path) in [
            (
                CompressionConfig {
                    gzip_level: 0,
                    ..CompressionConfig::default()
                },
                "routes.api_route.compression.gzip_level",
            ),
            (
                CompressionConfig {
                    gzip_level: 10,
                    ..CompressionConfig::default()
                },
                "routes.api_route.compression.gzip_level",
            ),
            (
                CompressionConfig {
                    brotli_quality: 12,
                    ..CompressionConfig::default()
                },
                "routes.api_route.compression.brotli_quality",
            ),
            (
                CompressionConfig {
                    algorithms: Vec::new(),
                    ..CompressionConfig::default()
                },
                "routes.api_route.compression.algorithms",
            ),
            (
                CompressionConfig {
                    algorithms: vec![CompressionAlgorithm::Br, CompressionAlgorithm::Br],
                    ..CompressionConfig::default()
                },
                "routes.api_route.compression.algorithms[1]",
            ),
        ] {
            let mut cfg = minimal_valid_config();
            cfg.routes.get_mut("api_route").unwrap().compression = Some(mutate);
            let issues = cfg.validate().expect_err("invalid compression must fail");
            assert!(
                issues.iter().any(|i| i.path == path),
                "missing {path}: {issues:?}"
            );
        }

        // Serde defaults: present block enables with documented defaults; alias parses.
        let parsed: CompressionConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed.enabled);
        assert_eq!(
            parsed.min_bytes,
            crate::types::ConfigByteSize::from_bytes(1024)
        );
        assert_eq!(
            parsed.algorithms,
            vec![
                CompressionAlgorithm::Zstd,
                CompressionAlgorithm::Br,
                CompressionAlgorithm::Gzip
            ]
        );
        let aliased: CompressionAlgorithm = serde_json::from_str("\"brotli\"").unwrap();
        assert_eq!(aliased, CompressionAlgorithm::Br);
    }

    #[test]
    fn validate_file_server_route_exclusivity() {
        let mut cfg = minimal_valid_config();
        cfg.routes.insert(
            "static".to_owned(),
            HttpRouteConfig {
                paths: vec!["/assets/{*rest}".to_owned()],
                file_server: Some(FileServerConfig {
                    root: std::path::PathBuf::from("./public"),
                    fallback: Some("index.html".to_owned()),
                    cache_control: Some("public, max-age=3600".to_owned()),
                    ..FileServerConfig::default()
                }),
                ..HttpRouteConfig::default()
            },
        );
        assert!(cfg.validate().is_ok());

        let mut both = minimal_valid_config();
        both.routes.get_mut("api_route").unwrap().file_server = Some(FileServerConfig {
            root: std::path::PathBuf::from("./public"),
            ..FileServerConfig::default()
        });
        let issues = both
            .validate()
            .expect_err("service + file_server must fail");
        assert!(issues.iter().any(|i| i.path == "routes.api_route"));

        let mut respond_and_fs = minimal_valid_config();
        respond_and_fs.routes.insert(
            "bad".to_owned(),
            HttpRouteConfig {
                respond: Some(StaticResponseConfig::default()),
                file_server: Some(FileServerConfig {
                    root: std::path::PathBuf::from("./public"),
                    ..FileServerConfig::default()
                }),
                ..HttpRouteConfig::default()
            },
        );
        assert!(respond_and_fs.validate().is_err());

        let mut redirect_and_fs = minimal_valid_config();
        redirect_and_fs.routes.insert(
            "bad".to_owned(),
            HttpRouteConfig {
                redirect: Some(StaticRedirectConfig {
                    to: "/ok".to_owned(),
                    ..StaticRedirectConfig::default()
                }),
                file_server: Some(FileServerConfig {
                    root: std::path::PathBuf::from("./public"),
                    ..FileServerConfig::default()
                }),
                ..HttpRouteConfig::default()
            },
        );
        assert!(redirect_and_fs.validate().is_err());

        let mut none = minimal_valid_config();
        none.routes
            .insert("empty".to_owned(), HttpRouteConfig::default());
        assert!(none.validate().is_err());
    }

    #[test]
    fn validate_file_server_field_rules() {
        let mut bad_fs = minimal_valid_config();
        bad_fs.routes.insert(
            "static".to_owned(),
            HttpRouteConfig {
                file_server: Some(FileServerConfig {
                    root: std::path::PathBuf::new(),
                    index: vec![
                        String::new(),
                        "sub/index.html".to_owned(),
                        "..".to_owned(),
                        "a\\b".to_owned(),
                        "bad\0".to_owned(),
                        "C:index.html".to_owned(),
                    ],
                    fallback: Some("../escape.html".to_owned()),
                    browse: true,
                    cache_control: Some("no-cache\r\nX-Injected: 1".to_owned()),
                    ..FileServerConfig::default()
                }),
                ..HttpRouteConfig::default()
            },
        );
        let issues = bad_fs
            .validate()
            .expect_err("invalid file_server must fail");
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.static.file_server.root")
        );
        for idx in 0..6 {
            let expected = format!("routes.static.file_server.index[{idx}]");
            assert!(
                issues.iter().any(|i| i.path == expected),
                "missing issue for {expected}: {issues:?}"
            );
        }
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.static.file_server.fallback")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.static.file_server.browse")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.path == "routes.static.file_server.cache_control")
        );

        for bad_fallback in ["/index.html", "C:index.html", "C:/index.html"] {
            let mut invalid_fallback_cfg = minimal_valid_config();
            invalid_fallback_cfg.routes.insert(
                "static".to_owned(),
                HttpRouteConfig {
                    file_server: Some(FileServerConfig {
                        root: std::path::PathBuf::from("./public"),
                        fallback: Some(bad_fallback.to_owned()),
                        ..FileServerConfig::default()
                    }),
                    ..HttpRouteConfig::default()
                },
            );
            let issues = invalid_fallback_cfg
                .validate()
                .expect_err("absolute or drive-prefixed fallback must be rejected");
            assert!(
                issues
                    .iter()
                    .any(|i| i.path == "routes.static.file_server.fallback"),
                "expected fallback issue for {bad_fallback}: {issues:?}"
            );
        }

        let mut unix_colon = minimal_valid_config();
        unix_colon.routes.insert(
            "static".to_owned(),
            HttpRouteConfig {
                file_server: Some(FileServerConfig {
                    root: std::path::PathBuf::from("./public"),
                    index: vec!["2026-12-15T00:00:00.html".to_owned()],
                    fallback: Some("2026-12-15T00:00:00.html".to_owned()),
                    ..FileServerConfig::default()
                }),
                ..HttpRouteConfig::default()
            },
        );
        assert!(unix_colon.validate().is_ok());
    }
}
