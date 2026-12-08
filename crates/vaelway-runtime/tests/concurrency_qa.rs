//! Bounded real-traffic QA: generation swaps, deployment recovery and TLS bundle churn.
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::{Router, http::StatusCode, routing::get};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use vaelway_core::config::{
    AutoRollbackConfig, CertStoreConfig, HttpRouteConfig, ListenerConfig, ListenerProtocol,
    ServiceConfig, SlotConfig, UpstreamConfig, VaelwayConfig,
};
use vaelway_core::traits::{CertificateStore, RevisionKind, ShiftWeightsRequest, StageSlotRequest};
use vaelway_deploy::DeploymentManager;
use vaelway_runtime::{RuntimeOptions, VaelwayRuntime};
use vaelway_tls::{DevCa, FileCertificateStore};

struct Backend {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn backend(body: &'static str, status: StatusCode) -> Backend {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(get(move || async move { (status, body) })),
        )
        .await
        .unwrap();
    });
    Backend { addr, task }
}
fn upstream(addr: SocketAddr) -> UpstreamConfig {
    UpstreamConfig {
        address: addr.to_string(),
        ..Default::default()
    }
}
fn config(dir: &TempDir, addr: SocketAddr) -> VaelwayConfig {
    let mut cfg = VaelwayConfig {
        state_dir: dir.path().join("state"),
        ..Default::default()
    };
    cfg.tls.store = CertStoreConfig::Memory;
    cfg.admin.enabled = false;
    cfg.listeners.insert(
        "http".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            h2c: true,
            drain_timeout: Duration::from_secs(2).into(),
            ..Default::default()
        },
    );
    cfg.services.insert(
        "api".into(),
        ServiceConfig {
            upstreams: vec![upstream(addr)],
            ..Default::default()
        },
    );
    cfg.routes
        .insert("api".into(), HttpRouteConfig::for_service("api"));
    cfg
}
fn options(cfg: VaelwayConfig) -> RuntimeOptions {
    RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    }
}
fn client(h2: bool) -> reqwest::Client {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5));
    if h2 {
        builder.http2_prior_knowledge()
    } else {
        builder.http1_only()
    }
    .build()
    .unwrap()
}
async fn bounded(condition: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(30), condition)
        .await
        .expect("QA deadline exceeded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_snapshot_swaps_keep_512_http1_and_h2_responses_generation_coherent() {
    let a = backend("a", StatusCode::OK).await;
    let b = backend("b", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let base = config(&dir, a.addr);
    let generation = |name: &str, addr| {
        let mut cfg = base.clone();
        let mut service = cfg.services.remove("api").unwrap();
        service.upstreams = vec![upstream(addr)];
        cfg.services.insert(name.into(), service);
        let route = cfg.routes.get_mut("api").unwrap();
        route.service = name.into();
        route
            .response_headers
            .set
            .insert("x-generation".into(), name.into());
        cfg
    };
    let cfg_a = generation("a", a.addr);
    let cfg_b = generation("b", b.addr);
    let running = VaelwayRuntime::start(options(cfg_a.clone())).await.unwrap();
    let url = format!("http://{}/", running.listeners()[0].bind);
    let barrier = Arc::new(Barrier::new(17));
    let mut tasks = Vec::new();
    for n in 0..16 {
        let barrier = barrier.clone();
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            let client = client(n % 2 == 0);
            for _ in 0..32 {
                barrier.wait().await;
                let response = client.get(&url).send().await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.version(),
                    if n % 2 == 0 {
                        reqwest::Version::HTTP_2
                    } else {
                        reqwest::Version::HTTP_11
                    }
                );
                let generation = response.headers()["x-generation"]
                    .to_str()
                    .unwrap()
                    .to_owned();
                assert_eq!(response.text().await.unwrap(), generation);
                barrier.wait().await;
            }
        }));
    }
    bounded(async {
        for n in 0..32 {
            barrier.wait().await;
            running
                .runtime_control()
                .apply_config_patch(
                    "qa",
                    "generation churn",
                    if n % 2 == 0 {
                        cfg_b.clone()
                    } else {
                        cfg_a.clone()
                    },
                )
                .await
                .unwrap();
            barrier.wait().await;
        }
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await;
    running.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "keep the traffic, rollback, durable recovery and restart assertions together"
)]
async fn concurrent_canary_real_500_error_rate_rollback_and_disk_restart_recover_exact_state() {
    let blue = backend("blue", StatusCode::OK).await;
    let green = backend("green", StatusCode::INTERNAL_SERVER_ERROR).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, blue.addr);
    let service = cfg.services.get_mut("api").unwrap();
    service.upstreams.clear();
    service.slots = BTreeMap::from([
        (
            "blue".into(),
            SlotConfig {
                weight: 100,
                upstreams: vec![upstream(blue.addr)],
            },
        ),
        (
            "green".into(),
            SlotConfig {
                weight: 0,
                upstreams: vec![upstream(blue.addr)],
            },
        ),
    ]);
    service.auto_rollback = Some(AutoRollbackConfig {
        enabled: true,
        min_requests: 8,
        consecutive_failures: 10_000,
        error_rate_threshold: 0.25,
        eval_interval: Duration::from_millis(10).into(),
        ..Default::default()
    });
    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let manager = running.deployments();
    manager
        .stage_slot(
            "api",
            StageSlotRequest {
                slot: "green".into(),
                upstreams: vec![upstream(green.addr)],
                actor: None,
                reason: None,
            },
            "qa",
        )
        .await
        .unwrap();
    // Explicit reload is a publication barrier, not a timing guess about event delivery.
    running
        .runtime_control()
        .trigger_reload("qa")
        .await
        .unwrap();
    let url = format!("http://{}/", running.listeners()[0].bind);
    let stop = Arc::new(AtomicBool::new(false));
    let failures = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(9));
    let mut tasks = Vec::new();
    for n in 0..8 {
        let stop = stop.clone();
        let failures = failures.clone();
        let barrier = barrier.clone();
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            let client = client(n % 2 == 0);
            barrier.wait().await;
            while !stop.load(Ordering::Acquire) {
                let response = client.get(&url).send().await.unwrap();
                let status = response.status();
                let body = response.text().await.unwrap();
                match status {
                    StatusCode::OK => assert_eq!(body, "blue"),
                    StatusCode::INTERNAL_SERVER_ERROR => {
                        assert_eq!(body, "green");
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                    other => panic!("unexpected proxy status {other}: {body}"),
                }
            }
        }));
    }
    bounded(async {
        barrier.wait().await;
        for blue_weight in [75, 100] {
            manager
                .shift_weights(
                    "api",
                    ShiftWeightsRequest {
                        weights: BTreeMap::from([
                            ("blue".into(), blue_weight),
                            ("green".into(), 100 - blue_weight),
                        ]),
                        force: true,
                        auto_rollback: Some(AutoRollbackConfig {
                            enabled: false,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    "qa",
                    &AlwaysHealthy,
                )
                .await
                .unwrap();
            running
                .runtime_control()
                .trigger_reload("qa")
                .await
                .unwrap();
        }
        manager
            .shift_weights(
                "api",
                ShiftWeightsRequest {
                    weights: BTreeMap::from([("blue".into(), 50), ("green".into(), 50)]),
                    force: true,
                    actor: None,
                    reason: None,
                    auto_rollback: None,
                },
                "qa",
                &AlwaysHealthy,
            )
            .await
            .unwrap();
        running
            .runtime_control()
            .trigger_reload("qa")
            .await
            .unwrap();
        loop {
            let rolled_back = manager
                .ledger()
                .list_revisions(None, None)
                .iter()
                .any(|r| r.kind == RevisionKind::AutoRollback);
            if rolled_back {
                break;
            }
            tokio::task::yield_now().await;
        }
        running
            .runtime_control()
            .trigger_reload("qa")
            .await
            .unwrap();
        stop.store(true, Ordering::Release);
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await;
    assert!(failures.load(Ordering::Relaxed) >= 8);
    let expected = BTreeMap::from([("blue".into(), 100), ("green".into(), 0)]);
    assert_eq!(manager.list_deployments()[0].weights, expected);
    assert_eq!(
        manager
            .ledger()
            .list_revisions(None, None)
            .iter()
            .filter(|r| r.kind == RevisionKind::AutoRollback)
            .count(),
        1
    );
    running.shutdown().await.unwrap();
    drop(manager);
    let recovered = DeploymentManager::open(&cfg.state_dir).unwrap();
    assert_eq!(recovered.list_deployments()[0].weights, expected);
    assert_eq!(
        recovered.staged_upstreams()["api"]["green"][0].address,
        green.addr.to_string()
    );
    drop(recovered);
    let restarted = VaelwayRuntime::start(options(cfg)).await.unwrap();
    assert_eq!(
        restarted.deployments().list_deployments()[0].weights,
        expected
    );
    let live = restarted.runtime_control().current_config().await;
    assert_eq!(
        live.services["api"].slots["green"].upstreams[0].address,
        green.addr.to_string()
    );
    assert_eq!(
        client(false)
            .get(format!("http://{}/", restarted.listeners()[0].bind))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "blue"
    );
    restarted.shutdown().await.unwrap();
}

struct AlwaysHealthy;
#[async_trait::async_trait]
impl vaelway_core::traits::SlotHealthChecker for AlwaysHealthy {
    async fn check_slot_health(
        &self,
        service: &str,
        slot: &str,
    ) -> vaelway_core::traits::SlotHealthSummary {
        vaelway_core::traits::SlotHealthSummary {
            service: service.into(),
            slot: slot.into(),
            total_upstreams: 1,
            healthy_upstreams: 1,
            open_circuit_breakers: 0,
            healthy: true,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_tls_handshakes_during_same_domain_atomic_file_bundle_replacement() {
    let backend = backend("secure", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, backend.addr);
    cfg.tls.store = CertStoreConfig::File {
        dir: dir.path().join("certs"),
        age_encrypt: false,
        age_recipient: None,
        age_identity_file: None,
    };
    let listener = cfg.listeners.get_mut("http").unwrap();
    listener.protocol = ListenerProtocol::Https;
    listener.tls = true;
    listener.h2c = false;
    let first = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let second = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let store = FileCertificateStore::from_store_config(&cfg.tls.store).unwrap();
    store.put(first.clone()).await.unwrap();
    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let addr = running.listeners()[0].bind;
    let url = format!("https://localhost:{}/", addr.port());
    let client = reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .resolve("localhost", addr)
        .add_root_certificate(
            reqwest::Certificate::from_pem(first.cert_chain_pem.as_bytes()).unwrap(),
        )
        .add_root_certificate(
            reqwest::Certificate::from_pem(second.cert_chain_pem.as_bytes()).unwrap(),
        )
        .build()
        .unwrap();
    let barrier = Arc::new(Barrier::new(9));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let client = client.clone();
        let url = url.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..24 {
                barrier.wait().await;
                // No idle pool: every request performs and verifies a fresh TLS handshake.
                assert_eq!(
                    client.get(&url).send().await.unwrap().text().await.unwrap(),
                    "secure"
                );
                barrier.wait().await;
            }
        }));
    }
    bounded(async {
        for n in 0..24 {
            barrier.wait().await;
            running
                .cert_store()
                .put(if n % 2 == 0 {
                    second.clone()
                } else {
                    first.clone()
                })
                .await
                .unwrap();
            // Guarantees resolver reconciliation overlaps the next batch as well as store events.
            running
                .runtime_control()
                .trigger_reload("qa")
                .await
                .unwrap();
            barrier.wait().await;
        }
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await;
    running.shutdown().await.unwrap();
    let inventory = FileCertificateStore::inspect_readonly(&cfg.tls.store).unwrap();
    assert_eq!(inventory.len(), 1);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the authenticated round trip and whole-state restart rollback in one regression"
)]
async fn redacted_admin_put_and_restart_whole_config_rollback_keep_live_credentials_and_weights() {
    let green = backend("green", StatusCode::OK).await;
    let backend = backend("blue", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, backend.addr);
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin.bearer_tokens = vec![vaelway_core::types::SecretString::new("live-secret")];
    let service = cfg.services.get_mut("api").unwrap();
    service.upstreams.clear();
    service.slots = BTreeMap::from([
        (
            "blue".into(),
            SlotConfig {
                weight: 100,
                upstreams: vec![upstream(backend.addr)],
            },
        ),
        (
            "green".into(),
            SlotConfig {
                weight: 0,
                upstreams: vec![upstream(green.addr)],
            },
        ),
    ]);
    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let initial = running.deployments().ledger().latest_revision_id().unwrap();
    let client = client(false);
    let admin = format!("http://{}", running.admin_addr().unwrap());
    let mut redacted: serde_json::Value = client
        .get(format!("{admin}/api/v1/config"))
        .bearer_auth("live-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    redacted["routes"]["api"]["response_headers"]["set"]["x-edited"] = "yes".into();
    let response = client
        .put(format!("{admin}/api/v1/config"))
        .bearer_auth("live-secret")
        .json(&redacted)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap()
    );
    assert_eq!(
        running
            .runtime_control()
            .current_config()
            .await
            .admin
            .bearer_tokens[0]
            .expose(),
        "live-secret"
    );
    running
        .deployments()
        .stage_slot(
            "api",
            StageSlotRequest {
                slot: "green".into(),
                upstreams: vec![upstream(backend.addr)],
                ..Default::default()
            },
            "qa",
        )
        .await
        .unwrap();
    running
        .deployments()
        .shift_weights(
            "api",
            ShiftWeightsRequest {
                weights: BTreeMap::from([("blue".into(), 0), ("green".into(), 100)]),
                force: true,
                ..Default::default()
            },
            "qa",
            &AlwaysHealthy,
        )
        .await
        .unwrap();
    running
        .runtime_control()
        .trigger_reload("qa")
        .await
        .unwrap();
    assert_eq!(
        running.runtime_control().current_config().await.services["api"].slots["green"].weight,
        100
    );
    running.shutdown().await.unwrap();
    let restarted = VaelwayRuntime::start(options(cfg)).await.unwrap();
    restarted
        .runtime_control()
        .rollback_config_revision("qa", &initial, "whole state")
        .await
        .unwrap();
    let current = restarted.runtime_control().current_config().await;
    assert_eq!(current.admin.bearer_tokens[0].expose(), "live-secret");
    assert_eq!(current.services["api"].slots["blue"].weight, 100);
    assert_eq!(current.services["api"].slots["green"].weight, 0);
    assert_eq!(
        current.services["api"].slots["green"].upstreams[0].address,
        green.addr.to_string()
    );
    assert!(
        restarted
            .deployments()
            .staged_upstreams()
            .get("api")
            .is_none_or(|slots| !slots.contains_key("green"))
    );
    let admin = format!("http://{}", restarted.admin_addr().unwrap());
    assert_eq!(
        client
            .get(format!("{admin}/api/v1/config"))
            .bearer_auth("[REDACTED]")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{admin}/api/v1/config"))
            .bearer_auth("live-secret")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("http://{}/", restarted.listeners()[0].bind))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "blue"
    );
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_revision_append_cannot_install_a_prepared_certificate_table() {
    let backend = backend("secure", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, backend.addr);
    let listener = cfg.listeners.get_mut("http").unwrap();
    listener.protocol = ListenerProtocol::Https;
    listener.tls = true;
    listener.h2c = false;
    let first = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let second = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let mut entries = Vec::new();
    for (name, cert) in [("first", &first), ("second", &second)] {
        let cert_pem = dir.path().join(format!("{name}.crt"));
        let key_pem = dir.path().join(format!("{name}.key"));
        std::fs::write(&cert_pem, &cert.cert_chain_pem).unwrap();
        std::fs::write(&key_pem, &cert.private_key_pem).unwrap();
        entries.push(vaelway_core::config::StaticCertEntry {
            domains: vec!["localhost".into()],
            cert_pem,
            key_pem,
        });
    }
    cfg.tls.static_certs = vec![entries[0].clone()];
    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let ledger = cfg.state_dir.join("ledger/deployments.jsonl");
    std::fs::rename(&ledger, ledger.with_extension("backup")).unwrap();
    std::fs::create_dir(&ledger).unwrap(); // Append must fail after successful certificate preparation.
    let mut candidate = cfg.clone();
    candidate.tls.static_certs = vec![entries[1].clone()];
    assert!(
        running
            .runtime_control()
            .apply_config_patch("qa", "failed append", candidate)
            .await
            .is_err()
    );
    assert_eq!(
        running
            .runtime_control()
            .current_config()
            .await
            .tls
            .static_certs,
        cfg.tls.static_certs
    );
    let addr = running.listeners()[0].bind;
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .add_root_certificate(
            reqwest::Certificate::from_pem(first.cert_chain_pem.as_bytes()).unwrap(),
        )
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    assert_eq!(
        client
            .get(format!("https://localhost:{}/", addr.port()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "secure"
    );
    running.shutdown().await.unwrap();
}
