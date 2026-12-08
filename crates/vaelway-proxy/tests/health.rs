mod common;

use std::sync::Arc;
use std::time::Duration;

use vaelway_core::config::{
    CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PassiveHealthConfig, UpstreamConfig,
};
use vaelway_core::traits::SlotHealthChecker;
use vaelway_proxy::HealthRegistry;

#[tokio::test]
async fn load_balancers_connection_caps_and_passive_recovery() {
    common::ring();
    let mut config = common::config("127.0.0.1:1".parse().unwrap());
    let service = config.services.get_mut("app").unwrap();
    service.upstreams.push(UpstreamConfig {
        address: "127.0.0.1:2".into(),
        weight: 3,
        max_conns: Some(1),
    });
    service.upstreams[0].max_conns = Some(1);
    service.passive_health = Some(PassiveHealthConfig {
        consecutive_failures: 1,
        eject_duration: Duration::from_millis(30).into(),
    });
    let snapshot = common::snapshot(config, 1);
    let health = HealthRegistry::new(snapshot.clone());
    let mut service = snapshot.services["app"].clone();
    let headers = http::HeaderMap::new();
    let ip = "192.0.2.1".parse().unwrap();
    let a = health
        .select_slot_and_upstream(&service, &headers, ip)
        .unwrap();
    let b = health
        .select_slot_and_upstream(&service, &headers, ip)
        .unwrap();
    assert_ne!(a.upstream.target.address, b.upstream.target.address);
    assert!(
        health
            .select_slot_and_upstream(&service, &headers, ip)
            .is_none()
    );
    a.upstream.record_outcome(false);
    let ejected = a.upstream.clone();
    drop(a);
    drop(b);
    assert!(!ejected.healthy());
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(ejected.healthy());
    service.lb = LbAlgorithm::Weighted;
    let mut weighted = [0; 2];
    for _ in 0..40 {
        let selected = health
            .select_slot_and_upstream(&service, &headers, ip)
            .unwrap();
        let i = usize::from(selected.upstream.target.address.ends_with(":2"));
        weighted[i] += 1;
    }
    assert_eq!(weighted, [10, 30]);
    service.lb = LbAlgorithm::IpHash;
    let address = health
        .select_slot_and_upstream(&service, &headers, ip)
        .unwrap()
        .upstream
        .target
        .address
        .clone();
    for _ in 0..10 {
        assert_eq!(
            health
                .select_slot_and_upstream(&service, &headers, ip)
                .unwrap()
                .upstream
                .target
                .address,
            address
        );
    }
    service.lb = LbAlgorithm::LeastConn;
    let a = health
        .select_slot_and_upstream(&service, &headers, ip)
        .unwrap();
    let b = health
        .select_slot_and_upstream(&service, &headers, ip)
        .unwrap();
    assert_ne!(a.upstream.target.address, b.upstream.target.address);
}

#[tokio::test]
async fn breaker_cooldown_single_probe_and_policy_reload() {
    common::ring();
    let mut config = common::config("127.0.0.1:1".parse().unwrap());
    config.services.get_mut("app").unwrap().circuit_breaker = Some(CircuitBreakerConfig {
        failure_threshold: 1,
        break_duration: Duration::from_millis(20).into(),
    });
    let snapshot = common::snapshot(config.clone(), 1);
    let health = HealthRegistry::new(snapshot.clone());
    let service = &snapshot.services["app"];
    let ip = "127.0.0.1".parse().unwrap();
    let headers = http::HeaderMap::new();
    let selected = health
        .select_slot_and_upstream(service, &headers, ip)
        .unwrap();
    selected.upstream.record_outcome(false);
    drop(selected);
    assert!(
        health
            .select_slot_and_upstream(service, &headers, ip)
            .is_none()
    );
    assert!(!health.check_slot_health("app", "default").await.healthy);
    tokio::time::sleep(Duration::from_millis(25)).await;
    let probe = health
        .select_slot_and_upstream(service, &headers, ip)
        .unwrap();
    assert!(
        health
            .select_slot_and_upstream(service, &headers, ip)
            .is_none()
    );
    probe.upstream.record_outcome(true);
    drop(probe);
    assert!(health.check_slot_health("app", "default").await.healthy);
    config
        .services
        .get_mut("app")
        .unwrap()
        .circuit_breaker
        .as_mut()
        .unwrap()
        .failure_threshold = 3;
    let snapshot = common::snapshot(config, 2);
    health.update(snapshot.clone());
    let selected = health
        .select_slot_and_upstream(&snapshot.services["app"], &headers, ip)
        .unwrap();
    selected.upstream.record_outcome(false);
    assert_eq!(
        health.reports()[0].slots[0].upstreams[0].circuit_state,
        "closed"
    );
}

#[tokio::test]
async fn active_http_probe_marks_backend_unhealthy_and_stops() {
    common::ring();
    let (address, backend) = common::backend().await;
    let mut config = common::config(address);
    config.services.get_mut("app").unwrap().health_check = Some(HealthCheckConfig {
        interval: Duration::from_millis(5).into(),
        timeout: Duration::from_millis(100).into(),
        healthy_threshold: 1,
        unhealthy_threshold: 1,
        expected_statuses: vec![204],
        ..HealthCheckConfig::default()
    });
    let health = Arc::new(HealthRegistry::new(common::snapshot(config, 1)));
    health.sync_probes();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !health.check_slot_health("app", "default").await.healthy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        health.reports()[0].slots[0].upstreams[0]
            .last_checked
            .is_some()
    );
    health.stop_probes();
    let checked = health.reports()[0].slots[0].upstreams[0].last_checked;
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(
        health.reports()[0].slots[0].upstreams[0].last_checked,
        checked
    );
    backend.abort();
}
