use serde_json::json;
use time::OffsetDateTime;
use vaelway_core::config::{
    AcmeChallengeType, HttpRouteConfig, ListenerConfig, ListenerProtocol, TcpServiceConfig,
    TcpTlsMode, UpstreamConfig,
};
use vaelway_core::traits::{CertMetadata, CertSource, ProviderHealth};
use vaelway_core::{
    REDACTED_SENTINEL, SecretString, VaelwayConfig, host_matches_pattern, normalize_http_path,
    normalize_http_path_strict, vaelway_config_json_schema,
};

#[test]
fn strict_paths_reject_ambiguous_encoding_and_normalize_parameterized_dots() {
    for raw in [
        "/app/%00",
        "/app/%2f",
        "/app/%2F",
        "/app/%5c",
        "/app/%5C",
        "/app\\admin",
        "/%",
        "/%2",
        "/%zz",
        "/app/foo/..%2fadmin",
        "/%c0%af",
        "/%ed%a0%80",
        "/\0",
    ] {
        assert!(normalize_http_path_strict(raw).is_err(), "{raw:?}");
    }
    for raw in [
        "/app/..;/admin",
        "/app/..;jsessionid=1/admin",
        "/app/%2e%2E%3bignored/admin",
        "/app/.%2e%3Bignored/admin",
    ] {
        assert_eq!(normalize_http_path_strict(raw).unwrap(), "/admin");
        assert_eq!(normalize_http_path(raw), "/admin");
    }
    assert_eq!(
        normalize_http_path_strict("/app/%2e;/ok").unwrap(),
        "/app/ok"
    );
    assert_eq!(
        normalize_http_path_strict("/a//b/../%e2%82%ac").unwrap(),
        "/a/%e2%82%ac"
    );
}

#[test]
fn host_wildcards_are_case_insensitive_single_label_only() {
    for (host, pattern, expected) in [
        ("a.example.com", "*.EXAMPLE.com", true),
        ("example.com", "*.example.com", false),
        ("a.b.example.com", "*.example.com", false),
        (".example.com", "*.example.com", false),
        ("API.example.com", "api.example.COM", true),
        ("anything", "*", true),
        ("evil-example.com", "*.example.com", false),
    ] {
        assert_eq!(
            host_matches_pattern(host, pattern),
            expected,
            "{host} {pattern}"
        );
    }
}

#[test]
fn redaction_markers_are_rejected_at_exact_secret_paths() {
    let mut cfg = VaelwayConfig::default();
    cfg.admin
        .bearer_tokens
        .push(SecretString::new(REDACTED_SENTINEL));
    cfg.acme.eab_hmac_key = Some(SecretString::new(REDACTED_SENTINEL));
    let issues = cfg.validate().unwrap_err();
    for path in ["admin.bearer_tokens[0]", "acme.eab_hmac_key"] {
        assert!(
            issues
                .iter()
                .any(|issue| issue.path == path && issue.message.contains("credential"))
        );
    }
}

#[test]
fn redacted_secret_merge_preserves_live_lists_and_individual_secrets() {
    let mut live = VaelwayConfig::default();
    live.admin.bearer_tokens = vec!["first".into(), "second".into()];
    live.acme.eab_hmac_key = Some("hmac".into());
    let mut incoming: VaelwayConfig = serde_json::from_value(live.redacted_json()).unwrap();
    incoming.admin.bearer_tokens.truncate(1);
    incoming.preserve_redacted_secrets_from(&live);
    assert_eq!(incoming, live);
    incoming.admin.bearer_tokens = vec!["new".into(), REDACTED_SENTINEL.into()];
    incoming.preserve_redacted_secrets_from(&live);
    assert_eq!(incoming.admin.bearer_tokens[0].expose(), "new");
    assert_eq!(incoming.admin.bearer_tokens[1].expose(), "second");
    incoming.admin.bearer_tokens.clear();
    incoming.acme.eab_hmac_key = None;
    incoming.preserve_redacted_secrets_from(&live);
    assert_eq!(incoming.admin.bearer_tokens, Vec::<SecretString>::new());
    assert!(incoming.acme.eab_hmac_key.is_none());
    incoming.admin.bearer_tokens = vec!["new".into(), "new2".into(), REDACTED_SENTINEL.into()];
    incoming.preserve_redacted_secrets_from(&live);
    assert!(
        incoming
            .validate()
            .unwrap_err()
            .iter()
            .any(|issue| issue.path == "admin.bearer_tokens[2]")
    );
}

#[test]
fn acme_wire_spellings_and_aliases_match_schema() {
    let schema = vaelway_config_json_schema();
    for (variant, canonical, aliases) in [
        (AcmeChallengeType::Http01, "http-01", vec!["http01"]),
        (
            AcmeChallengeType::TlsAlpn01,
            "tls-alpn-01",
            vec!["tls-alpn01", "tls_alpn01"],
        ),
    ] {
        assert_eq!(serde_json::to_value(variant).unwrap(), json!(canonical));
        assert!(
            schema["$defs"]["AcmeConfig"]["properties"]["challenge"]["enum"]
                .as_array()
                .unwrap()
                .contains(&json!(canonical))
        );
        for value in std::iter::once(canonical).chain(aliases) {
            assert_eq!(
                serde_json::from_value::<AcmeChallengeType>(json!(value)).unwrap(),
                variant
            );
        }
    }
}

#[test]
fn route_and_listener_defaults_match_schema_and_remain_overridable() {
    assert!(HttpRouteConfig::default().websocket);
    assert!(
        serde_json::from_value::<HttpRouteConfig>(json!({}))
            .unwrap()
            .websocket
    );
    assert!(
        !serde_json::from_value::<HttpRouteConfig>(json!({"websocket":false}))
            .unwrap()
            .websocket
    );
    assert_eq!(ListenerConfig::default().max_connections, Some(4096));
    assert_eq!(
        serde_json::from_value::<ListenerConfig>(json!({"max_connections":null}))
            .unwrap()
            .max_connections,
        None
    );
    let schema = vaelway_config_json_schema();
    assert_eq!(
        schema["$defs"]["HttpRouteConfig"]["properties"]["websocket"]["default"],
        true
    );
    assert_eq!(
        schema["$defs"]["ListenerConfig"]["properties"]["max_connections"]["default"],
        4096
    );
}

#[test]
fn public_timestamps_use_rfc3339_and_optional_timestamps_roundtrip() {
    let cert = CertMetadata {
        id: "example.com".into(),
        domains: vec![],
        issuer: String::new(),
        not_before: OffsetDateTime::UNIX_EPOCH,
        not_after: OffsetDateTime::UNIX_EPOCH,
        serial_hex: String::new(),
        source: CertSource::SelfSigned,
        encrypted_at_rest: false,
    };
    let json = serde_json::to_value(&cert).unwrap();
    assert_eq!(json["not_before"], "1970-01-01T00:00:00Z");
    assert_eq!(serde_json::from_value::<CertMetadata>(json).unwrap(), cert);
    let health = ProviderHealth {
        name: "file".into(),
        healthy: true,
        degraded: false,
        message: None,
        last_sync: Some(OffsetDateTime::UNIX_EPOCH),
    };
    let value = serde_json::to_value(&health).unwrap();
    assert_eq!(value["last_sync"], "1970-01-01T00:00:00Z");
    assert_eq!(
        serde_json::from_value::<ProviderHealth>(value)
            .unwrap()
            .last_sync,
        health.last_sync
    );
}

#[test]
fn ambiguous_tcp_modes_are_rejected_but_single_and_sni_dispatch_are_allowed() {
    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "tcp".into(),
        ListenerConfig {
            protocol: ListenerProtocol::Tcp,
            ..Default::default()
        },
    );
    let service = TcpServiceConfig {
        listener: "tcp".into(),
        mode: TcpTlsMode::Postgres,
        upstreams: vec![UpstreamConfig {
            address: "127.0.0.1:5432".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    cfg.tcp_services.insert("a".into(), service.clone());
    assert!(cfg.validate().is_ok());
    cfg.tcp_services.insert(
        "b".into(),
        TcpServiceConfig {
            mode: TcpTlsMode::Mysql,
            ..service
        },
    );
    assert!(
        cfg.validate()
            .unwrap_err()
            .iter()
            .any(|issue| issue.path == "listeners.tcp")
    );
    for (name, service) in &mut cfg.tcp_services {
        service.mode = TcpTlsMode::RawTls;
        service.sni = vec![format!("{name}.example.com")];
    }
    assert!(cfg.validate().is_ok());
    cfg.tcp_services.get_mut("a").unwrap().sni.clear();
    assert!(cfg.validate().is_err());
}
#[test]
fn disabled_dashboard_namespace_and_database_sni_constraints_are_validated() {
    for base in ["/", "/api", "/api/v1", "/ui/../api", "/ui/..;/api"] {
        let mut cfg = vaelway_core::VaelwayConfig::default();
        cfg.dashboard.enabled = false;
        cfg.dashboard.base_path = base.into();
        assert!(
            cfg.validate()
                .unwrap_err()
                .iter()
                .any(|issue| issue.path == "dashboard.base_path")
        );
    }
    let mut cfg = vaelway_core::VaelwayConfig::default();
    cfg.listeners.insert(
        "tcp".into(),
        vaelway_core::config::ListenerConfig {
            protocol: vaelway_core::config::ListenerProtocol::Tcp,
            ..Default::default()
        },
    );
    cfg.tcp_services.insert(
        "pg".into(),
        vaelway_core::config::TcpServiceConfig {
            listener: "tcp".into(),
            mode: vaelway_core::config::TcpTlsMode::Postgres,
            sni: vec!["db.example.com".into()],
            upstreams: vec![vaelway_core::config::UpstreamConfig {
                address: "127.0.0.1:5432".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    assert!(
        cfg.validate()
            .unwrap_err()
            .iter()
            .any(|issue| issue.path == "tcp_services.pg.sni")
    );
}

#[test]
fn proxy_protocol_inbound_validation_rules() {
    use vaelway_core::config::{IpListConfig, ProxyProtocolInboundConfig};
    use vaelway_core::types::ConfigDuration;

    let has_issue = |c: &VaelwayConfig, prefix: &str| {
        c.validate()
            .unwrap_err()
            .iter()
            .any(|issue| issue.path.starts_with(prefix))
    };

    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "http".into(),
        ListenerConfig {
            proxy_protocol: ProxyProtocolInboundConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert!(has_issue(&cfg, "listeners.http.proxy_protocol"));

    for bad_cidr in ["0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"] {
        let mut bad = cfg.clone();
        bad.listeners
            .get_mut("http")
            .unwrap()
            .proxy_protocol
            .trusted_cidrs = vec![bad_cidr.parse().unwrap()];
        assert!(
            has_issue(&bad, "listeners.http.proxy_protocol.trusted_cidrs"),
            "expected catch-all CIDR rejection for {bad_cidr}"
        );
    }

    let mut unknown_list = cfg.clone();
    unknown_list
        .listeners
        .get_mut("http")
        .unwrap()
        .proxy_protocol
        .trusted_lists = vec!["missing_feed".into()];
    assert!(has_issue(
        &unknown_list,
        "listeners.http.proxy_protocol.trusted_lists"
    ));

    let mut bad_bounds = cfg.clone();
    {
        let pp = &mut bad_bounds.listeners.get_mut("http").unwrap().proxy_protocol;
        pp.trusted_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        pp.allow_versions.clear();
        pp.read_timeout = ConfigDuration::from_secs(0);
        pp.max_header_bytes = vaelway_core::types::ConfigByteSize::from_bytes(15);
    }
    for prefix in [
        "listeners.http.proxy_protocol.allow_versions",
        "listeners.http.proxy_protocol.read_timeout",
        "listeners.http.proxy_protocol.max_header_bytes",
    ] {
        assert!(has_issue(&bad_bounds, prefix));
    }
    bad_bounds
        .listeners
        .get_mut("http")
        .unwrap()
        .proxy_protocol
        .max_header_bytes = vaelway_core::types::ConfigByteSize::from_bytes(65_537);
    assert!(has_issue(
        &bad_bounds,
        "listeners.http.proxy_protocol.max_header_bytes"
    ));

    let mut valid_list = cfg.clone();
    valid_list.ip_lists.insert(
        "nlb".into(),
        IpListConfig::Inline {
            cidrs: vec!["10.10.0.0/16".parse().unwrap()],
            allow_catch_all: false,
        },
    );
    let pp = &mut valid_list.listeners.get_mut("http").unwrap().proxy_protocol;
    pp.trusted_lists = vec!["nlb".into()];
    pp.max_header_bytes = vaelway_core::types::ConfigByteSize::from_bytes(16);
    assert!(valid_list.validate().is_ok());
    valid_list
        .listeners
        .get_mut("http")
        .unwrap()
        .proxy_protocol
        .max_header_bytes = vaelway_core::types::ConfigByteSize::from_bytes(65_536);
    assert!(valid_list.validate().is_ok());

    let mut inherited = cfg;
    inherited.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    assert!(inherited.validate().is_ok());
}

#[test]
fn proxy_protocol_rejects_inherited_and_list_catch_alls() {
    use vaelway_core::config::{IpListConfig, ProxyProtocolInboundConfig};

    let has_issue = |c: &VaelwayConfig, prefix: &str| {
        c.validate()
            .unwrap_err()
            .iter()
            .any(|issue| issue.path.starts_with(prefix))
    };

    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "http".into(),
        ListenerConfig {
            proxy_protocol: ProxyProtocolInboundConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );

    for bad_cidr in ["0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"] {
        let mut bad_inherited = cfg.clone();
        bad_inherited.security.trusted_proxies = vec![bad_cidr.parse().unwrap()];
        assert!(
            has_issue(&bad_inherited, "listeners.http.proxy_protocol"),
            "expected inherited catch-all CIDR rejection for {bad_cidr}"
        );
    }

    let mut catch_all_list_cfg = cfg.clone();
    catch_all_list_cfg.ip_lists.insert(
        "wide_open".into(),
        IpListConfig::Inline {
            cidrs: vec!["0.0.0.0/0".parse().unwrap()],
            allow_catch_all: true,
        },
    );
    catch_all_list_cfg.security.trusted_proxies_lists = vec!["wide_open".into()];
    assert!(has_issue(
        &catch_all_list_cfg,
        "listeners.http.proxy_protocol"
    ));

    let mut explicit_catch_all_list = cfg;
    explicit_catch_all_list.ip_lists.insert(
        "wide_open".into(),
        IpListConfig::Inline {
            cidrs: vec!["0.0.0.0/0".parse().unwrap()],
            allow_catch_all: true,
        },
    );
    explicit_catch_all_list
        .listeners
        .get_mut("http")
        .unwrap()
        .proxy_protocol
        .trusted_lists = vec!["wide_open".into()];
    assert!(has_issue(
        &explicit_catch_all_list,
        "listeners.http.proxy_protocol.trusted_lists"
    ));
}

#[test]
fn catch_all_sites_reject_wide_and_split_networks() {
    use vaelway_core::config::{IpListConfig, ProxyProtocolInboundConfig, TrustedProxyAuthConfig};

    let has_issue = |c: &VaelwayConfig, prefix: &str| {
        c.validate()
            .unwrap_err()
            .iter()
            .any(|issue| issue.path.starts_with(prefix))
    };

    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "http".into(),
        ListenerConfig {
            proxy_protocol: ProxyProtocolInboundConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );

    for bad_cidr in ["::ffff:0:0/95", "::/1"] {
        let mut explicit = cfg.clone();
        explicit
            .listeners
            .get_mut("http")
            .unwrap()
            .proxy_protocol
            .trusted_cidrs = vec![bad_cidr.parse().unwrap()];
        assert!(
            has_issue(&explicit, "listeners.http.proxy_protocol.trusted_cidrs"),
            "explicit proxy_protocol.trusted_cidrs must reject {bad_cidr}"
        );

        let mut inherited = cfg.clone();
        inherited.security.trusted_proxies = vec![bad_cidr.parse().unwrap()];
        assert!(
            has_issue(&inherited, "listeners.http.proxy_protocol"),
            "inherited security.trusted_proxies must reject {bad_cidr}"
        );

        let mut admin = VaelwayConfig::default();
        admin.admin.trusted_proxy = Some(TrustedProxyAuthConfig {
            enabled: true,
            trusted_cidrs: vec![bad_cidr.parse().unwrap()],
            ..Default::default()
        });
        assert!(
            has_issue(&admin, "admin.trusted_proxy.trusted_cidrs"),
            "admin.trusted_proxy.trusted_cidrs must reject {bad_cidr}"
        );
    }

    for split in [vec!["0.0.0.0/1", "128.0.0.0/1"], vec!["::/1", "8000::/1"]] {
        let mut bad = VaelwayConfig::default();
        bad.ip_lists.insert(
            "feed".into(),
            IpListConfig::Inline {
                cidrs: split.iter().map(|c| c.parse().unwrap()).collect(),
                allow_catch_all: false,
            },
        );
        assert!(
            has_issue(&bad, "ip_lists.feed"),
            "split-half inline ip_list must be rejected: {split:?}"
        );
        bad.ip_lists.insert(
            "feed".into(),
            IpListConfig::Inline {
                cidrs: split.iter().map(|c| c.parse().unwrap()).collect(),
                allow_catch_all: true,
            },
        );
        assert!(bad.validate().is_ok(), "split-half with opt-in: {split:?}");
    }
}
