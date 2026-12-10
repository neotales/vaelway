//! Defaults, action exclusivity, limits, and schema contracts for product routes.
use std::collections::BTreeMap;

use serde_json::json;
use vaelway_core::{VaelwayConfig, snapshot::RuntimeSnapshot};

#[test]
fn route_action_validation_and_forward_auth_defaults() {
    for action in [
        json!({}),
        json!({"respond": {}, "redirect": {"to": "/"}}),
        json!({"respond": {"status": 99}}),
        json!({"respond": {"status": 600}}),
        json!({"respond": {"body": "x".repeat(65537)}}),
        json!({"respond": {"body": "é".repeat(32769)}}),
        json!({"redirect": {"to": ""}}),
        json!({"redirect": {"to": "/", "status": 200}}),
        json!({"respond": {}, "forward_auth": {"url": "file:///auth"}}),
        json!({"respond": {}, "forward_auth": {"url": "http://"}}),
    ] {
        let config: VaelwayConfig =
            serde_json::from_value(json!({"routes": {"test": action}})).unwrap();
        assert!(config.validate().is_err());
    }
    let config: VaelwayConfig = serde_json::from_value(json!({
        "routes": {
            "health": {"respond": {"body": "x".repeat(65536)}, "forward_auth": {"url": "https://auth.example.com/forward-auth"}, "max_body_bytes": 0},
            "old": {"redirect": {"to": "/health"}}
        }
    })).unwrap();
    config.validate().unwrap();
    let auth = config.routes["health"].forward_auth.as_ref().unwrap();
    assert_eq!(auth.timeout.0.as_secs(), 5);
    assert_eq!(auth.pass_headers, ["Cookie", "Authorization", "X-API-Key"]);
    assert_eq!(config.routes["old"].redirect.as_ref().unwrap().status, 308);
    let snapshot = RuntimeSnapshot::compile("test", 1, config, &BTreeMap::new()).unwrap();
    let health = snapshot
        .http_hosts
        .fallback
        .routes
        .iter()
        .find(|r| r.name == "health")
        .unwrap();
    assert_eq!(health.max_body_bytes, 0);
    let old = snapshot
        .http_hosts
        .fallback
        .routes
        .iter()
        .find(|r| r.name == "old")
        .unwrap();
    assert_eq!(old.max_body_bytes, 10_000_000);
    let schema = vaelway_core::schema::vaelway_config_json_schema();
    assert!(schema["$defs"]["HttpRouteConfig"]["oneOf"].is_array());
    assert_eq!(
        schema["$defs"]["ServiceConfig"]["properties"]["preserve_host"]["default"],
        true
    );
}
