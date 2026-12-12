//! Integration tests for `vaelway-deploy` lifecycle, health gates, auto-rollback, and disk recovery.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tempfile::TempDir;
use tokio::sync::watch;
use vaelway_core::config::{
    AutoRollbackConfig, ListenerConfig, ListenerProtocol, ServiceConfig, SlotConfig,
    UpstreamConfig, VaelwayConfig,
};
use vaelway_core::error::VaelwayError;
use vaelway_core::snapshot::RuntimeSnapshot;
use vaelway_core::traits::{
    DeploymentState, PromoteSlotRequest, RevisionKind, RollbackRequest, ShiftWeightsRequest,
    SlotHealthChecker, SlotHealthSummary, StageSlotRequest,
};
use vaelway_core::types::{ConfigDuration, SecretString};
use vaelway_deploy::{DeploymentEvent, DeploymentLedger, DeploymentManager, SlotOutcomeRecorder};

#[derive(Debug, Default)]
struct MockHealthChecker {
    slots: Mutex<HashMap<(String, String), SlotHealthSummary>>,
}

impl MockHealthChecker {
    fn set_healthy(&self, service: &str, slot: &str, healthy_upstreams: usize) {
        let mut guard = self.slots.lock().unwrap();
        guard.insert(
            (service.to_owned(), slot.to_owned()),
            SlotHealthSummary {
                service: service.to_owned(),
                slot: slot.to_owned(),
                total_upstreams: healthy_upstreams.max(1),
                healthy_upstreams,
                open_circuit_breakers: 0,
                healthy: healthy_upstreams > 0,
            },
        );
    }

    fn set_unhealthy(&self, service: &str, slot: &str, open_cb: usize) {
        let mut guard = self.slots.lock().unwrap();
        guard.insert(
            (service.to_owned(), slot.to_owned()),
            SlotHealthSummary {
                service: service.to_owned(),
                slot: slot.to_owned(),
                total_upstreams: 1,
                healthy_upstreams: usize::from(open_cb > 0),
                open_circuit_breakers: open_cb,
                healthy: false,
            },
        );
    }
}

#[async_trait]
impl SlotHealthChecker for MockHealthChecker {
    async fn check_slot_health(&self, service: &str, slot: &str) -> SlotHealthSummary {
        let guard = self.slots.lock().unwrap();
        guard
            .get(&(service.to_owned(), slot.to_owned()))
            .cloned()
            .unwrap_or_else(|| SlotHealthSummary {
                service: service.to_owned(),
                slot: slot.to_owned(),
                total_upstreams: 0,
                healthy_upstreams: 0,
                open_circuit_breakers: 0,
                healthy: false,
            })
    }
}

fn upstream(addr: &str) -> UpstreamConfig {
    UpstreamConfig {
        address: addr.to_owned(),
        weight: 1,
        max_conns: None,
    }
}

fn sample_blue_green_config(auto_rollback: Option<AutoRollbackConfig>) -> VaelwayConfig {
    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "http".to_owned(),
        ListenerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        },
    );

    let mut slots = BTreeMap::new();
    slots.insert(
        "blue".to_owned(),
        SlotConfig {
            weight: 100,
            upstreams: vec![upstream("127.0.0.1:8081")],
        },
    );
    slots.insert(
        "green".to_owned(),
        SlotConfig {
            weight: 0,
            upstreams: vec![upstream("127.0.0.1:8082")],
        },
    );

    cfg.services.insert(
        "api".to_owned(),
        ServiceConfig {
            slots,
            auto_rollback,
            ..ServiceConfig::default()
        },
    );
    cfg
}

fn stage_request(slot: &str, address: &str) -> StageSlotRequest {
    StageSlotRequest {
        slot: slot.into(),
        upstreams: vec![UpstreamConfig {
            address: address.into(),
            weight: 7,
            max_conns: Some(19),
        }],
        actor: None,
        reason: None,
    }
}

fn block_appends(dir: &std::path::Path) {
    let ledger = dir.join("ledger/deployments.jsonl");
    if ledger.exists() {
        std::fs::rename(&ledger, ledger.with_extension("saved")).unwrap();
    }
    std::fs::create_dir(ledger).unwrap();
}

fn unblock_appends(dir: &std::path::Path) {
    let ledger = dir.join("ledger/deployments.jsonl");
    std::fs::remove_dir(&ledger).unwrap();
    if ledger.with_extension("saved").exists() {
        std::fs::rename(ledger.with_extension("saved"), ledger).unwrap();
    }
}

#[tokio::test]
async fn staggered_initial_slots_preserve_stable_weights_on_rollback() {
    let dir = TempDir::new().unwrap();
    let manager = DeploymentManager::open(dir.path()).unwrap();
    let cfg = sample_blue_green_config(None);
    let mut green_only = cfg.clone();
    green_only
        .services
        .get_mut("api")
        .unwrap()
        .slots
        .remove("blue");
    manager.sync_from_config(&green_only);
    manager.sync_from_config(&cfg);
    let initial = BTreeMap::from([("blue".to_owned(), 100), ("green".to_owned(), 0)]);
    assert_eq!(manager.authoritative_weights()["api"], initial);
    manager
        .promote_slot(
            "api",
            PromoteSlotRequest {
                slot: "green".into(),
                force: true,
                auto_rollback: None,
                actor: None,
                reason: None,
            },
            "test",
            &MockHealthChecker::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        manager.authoritative_weights()["api"],
        BTreeMap::from([("blue".to_owned(), 0), ("green".to_owned(), 100)])
    );
    manager
        .rollback_service("api", RollbackRequest::default(), "test")
        .await
        .unwrap();
    assert_eq!(manager.authoritative_weights()["api"], initial);
}

#[tokio::test]
async fn restart_and_jsonl_only_replay_restore_exact_staged_endpoints() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_blue_green_config(None);
    let manager = DeploymentManager::open(dir.path()).unwrap();
    manager.sync_from_config(&cfg);
    let checker = MockHealthChecker::default();
    for slot in ["green", "api-only"] {
        let revision = manager
            .stage_slot("api", stage_request(slot, "127.0.0.1:9999"), "test")
            .await
            .unwrap();
        assert!(
            revision.deployment_snapshot.unwrap()["services"]["api"]["staged_upstreams"][slot]
                .is_array()
        );
        manager
            .promote_slot(
                "api",
                PromoteSlotRequest {
                    slot: slot.into(),
                    force: true,
                    auto_rollback: None,
                    actor: None,
                    reason: None,
                },
                "test",
                &checker,
            )
            .await
            .unwrap();
    }
    let expected = manager.staged_upstreams();
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("ledger/state.json")).unwrap())
            .unwrap();
    assert_eq!(state["staged_upstreams"]["api"]["api-only"][0]["weight"], 7);
    drop(manager);
    for without_checkpoint in [false, true] {
        if without_checkpoint {
            std::fs::remove_file(dir.path().join("ledger/state.json")).unwrap();
        }
        let reopened = DeploymentManager::open(dir.path()).unwrap();
        reopened.sync_from_config(&cfg);
        assert_eq!(reopened.staged_upstreams(), expected);
        assert_eq!(reopened.authoritative_weights()["api"]["api-only"], 100);
        assert_eq!(
            reopened.get_deployment("api").unwrap().slots["api-only"].upstreams,
            expected["api"]["api-only"]
        );
    }
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(dir.path().join("ledger/deployments.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn append_failure_leaves_stage_shift_and_manual_rollback_unchanged() {
    let dir = TempDir::new().unwrap();
    let manager = DeploymentManager::open(dir.path()).unwrap();
    manager.sync_from_config(&sample_blue_green_config(None));
    let before = serde_json::to_value(manager.list_deployments()).unwrap();
    block_appends(dir.path());
    assert!(
        manager
            .stage_slot("api", stage_request("new", "127.0.0.1:9999"), "test")
            .await
            .is_err()
    );
    assert_eq!(
        serde_json::to_value(manager.list_deployments()).unwrap(),
        before
    );
    assert!(manager.staged_upstreams().is_empty());
    unblock_appends(dir.path());
    manager
        .stage_slot("api", stage_request("green", "127.0.0.1:9999"), "test")
        .await
        .unwrap();
    let checker = MockHealthChecker::default();
    let promote = || PromoteSlotRequest {
        slot: "green".into(),
        force: true,
        auto_rollback: None,
        actor: None,
        reason: None,
    };
    let before = serde_json::to_value(manager.list_deployments()).unwrap();
    block_appends(dir.path());
    assert!(
        manager
            .promote_slot("api", promote(), "test", &checker)
            .await
            .is_err()
    );
    assert_eq!(
        serde_json::to_value(manager.list_deployments()).unwrap(),
        before
    );
    unblock_appends(dir.path());
    manager
        .promote_slot("api", promote(), "test", &checker)
        .await
        .unwrap();
    let before = serde_json::to_value(manager.list_deployments()).unwrap();
    block_appends(dir.path());
    assert!(
        manager
            .rollback_service("api", RollbackRequest::default(), "test")
            .await
            .is_err()
    );
    assert_eq!(
        serde_json::to_value(manager.list_deployments()).unwrap(),
        before
    );
    unblock_appends(dir.path());
    manager
        .rollback_service("api", RollbackRequest::default(), "test")
        .await
        .unwrap();
    assert_eq!(manager.authoritative_weights()["api"]["blue"], 100);
}

#[tokio::test]
async fn synced_append_commits_even_when_checkpoint_rename_fails() {
    let dir = TempDir::new().unwrap();
    let manager = DeploymentManager::open(dir.path()).unwrap();
    manager.sync_from_config(&sample_blue_green_config(None));
    std::fs::create_dir(dir.path().join("ledger/state.json")).unwrap();
    let revision = manager
        .stage_slot("api", stage_request("green", "127.0.0.1:9999"), "test")
        .await
        .unwrap();
    assert_eq!(
        manager.ledger().latest_revision_id(),
        Some(revision.revision_id)
    );
    std::fs::remove_dir(dir.path().join("ledger/state.json")).unwrap();
    let reopened = DeploymentManager::open(dir.path()).unwrap();
    assert_eq!(reopened.staged_upstreams(), manager.staged_upstreams());
    reopened
        .stage_slot("api", stage_request("new", "127.0.0.1:9998"), "test")
        .await
        .unwrap();
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(dir.path().join("ledger/state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn torn_trailing_line_is_repaired_but_interior_corruption_is_rejected() {
    use std::io::Write;
    let dir = TempDir::new().unwrap();
    let manager = DeploymentManager::open(dir.path()).unwrap();
    manager.sync_from_config(&sample_blue_green_config(None));
    manager
        .stage_slot("api", stage_request("green", "127.0.0.1:9999"), "test")
        .await
        .unwrap();
    let path = dir.path().join("ledger/deployments.jsonl");
    let good = std::fs::read(&path).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"{\"revision_id\":")
        .unwrap();
    let reopened = DeploymentManager::open(dir.path()).unwrap();
    assert_eq!(reopened.staged_upstreams(), manager.staged_upstreams());
    assert_eq!(std::fs::read(&path).unwrap(), good);
    let mut corrupt = b"not json\n".to_vec();
    corrupt.extend_from_slice(&good);
    std::fs::write(&path, corrupt).unwrap();
    assert!(DeploymentManager::open(dir.path()).is_err());
}

#[tokio::test]
async fn historical_restore_recovers_weights_staged_membership_and_live_secrets_after_restart() {
    let dir = TempDir::new().unwrap();
    let mut config = sample_blue_green_config(None);
    config.admin.bearer_tokens = vec!["live-token".into()];
    config.acme.eab_hmac_key = Some("live-eab".into());
    let manager = DeploymentManager::open(dir.path()).unwrap();
    manager.sync_from_config(&config);
    manager
        .stage_slot("api", stage_request("green", "127.0.0.1:9001"), "test")
        .await
        .unwrap();
    let historical = manager
        .record_config_revision(RevisionKind::ConfigApply, "test", "baseline", &config)
        .unwrap();
    manager
        .stage_slot("api", stage_request("green", "127.0.0.1:9002"), "test")
        .await
        .unwrap();
    manager
        .stage_slot("api", stage_request("new", "127.0.0.1:9003"), "test")
        .await
        .unwrap();
    manager
        .promote_slot(
            "api",
            PromoteSlotRequest {
                slot: "new".into(),
                force: true,
                auto_rollback: None,
                actor: None,
                reason: None,
            },
            "test",
            &MockHealthChecker::default(),
        )
        .await
        .unwrap();
    drop(manager);
    let manager = DeploymentManager::open(dir.path()).unwrap();
    let (restored, revision) = manager
        .restore_from_revision(&historical.revision_id, &config, "operator", "restore")
        .unwrap();
    assert_eq!(revision.kind, RevisionKind::ConfigRollback);
    assert_eq!(restored.admin.bearer_tokens[0].expose(), "live-token");
    assert_eq!(restored.acme.eab_hmac_key.unwrap().expose(), "live-eab");
    assert_eq!(manager.authoritative_weights()["api"]["blue"], 100);
    assert_eq!(
        manager.staged_upstreams()["api"]["green"][0].address,
        "127.0.0.1:9001"
    );
    assert!(!manager.staged_upstreams()["api"].contains_key("new"));
    assert!(
        !std::fs::read_to_string(dir.path().join("ledger/deployments.jsonl"))
            .unwrap()
            .contains("live-token")
    );
    let reopened = DeploymentManager::open(dir.path()).unwrap();
    assert_eq!(reopened.staged_upstreams(), manager.staged_upstreams());
}

#[tokio::test]
async fn stage_and_health_gate_blocks_unhealthy_unless_forced() {
    let mgr = DeploymentManager::in_memory();
    let cfg = sample_blue_green_config(None);
    mgr.sync_from_config(&cfg);

    let mut events = mgr.subscribe().expect("event channel");
    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "blue", 1);
    checker.set_unhealthy("api", "green", 0);

    // Stage new green upstreams at weight 0
    let stage_rev = mgr
        .stage_slot(
            "api",
            StageSlotRequest {
                slot: "green".to_owned(),
                upstreams: vec![upstream("127.0.0.1:8092")],
                actor: None,
                reason: Some("deploy v2".to_owned()),
            },
            "ci-bot",
        )
        .await
        .expect("stage green");

    assert_eq!(stage_rev.revision_id, "rev-0001");
    assert_eq!(stage_rev.kind, RevisionKind::ServiceStage);
    assert_eq!(stage_rev.actor, "ci-bot");

    let view = mgr.get_deployment("api").expect("api view");
    assert_eq!(view.state, DeploymentState::Staged);
    assert_eq!(view.weights["blue"], 100);
    assert_eq!(view.weights["green"], 0);
    assert_eq!(view.slots["green"].upstreams[0].address, "127.0.0.1:8092");

    // Staged upstreams are exported for RuntimeSnapshot::compile merging
    let staged = mgr.staged_upstreams();
    assert_eq!(staged["api"]["green"][0].address, "127.0.0.1:8092");

    // Staging into active slot (weight > 0) must fail with Conflict
    let conflict = mgr
        .stage_slot(
            "api",
            StageSlotRequest {
                slot: "blue".to_owned(),
                upstreams: vec![upstream("127.0.0.1:8099")],
                actor: None,
                reason: None,
            },
            "ci-bot",
        )
        .await
        .expect_err("cannot stage active slot");
    assert!(matches!(conflict, VaelwayError::Conflict(_)));

    // Unhealthy green slot blocks promote when force=false
    let gate_err = mgr
        .promote_slot(
            "api",
            PromoteSlotRequest {
                slot: "green".to_owned(),
                force: false,
                actor: None,
                reason: None,
                auto_rollback: None,
            },
            "deployer",
            &checker,
        )
        .await
        .expect_err("health gate must block promote");
    assert!(matches!(gate_err, VaelwayError::HealthGate(_)));

    // Weights remain unchanged
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 100);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 0);

    // force=true overrides the health gate
    let forced_rev = mgr
        .promote_slot(
            "api",
            PromoteSlotRequest {
                slot: "green".to_owned(),
                force: true,
                actor: Some("sre-lead".to_owned()),
                reason: Some("emergency override".to_owned()),
                auto_rollback: None,
            },
            "deployer",
            &checker,
        )
        .await
        .expect("forced promote succeeds");
    assert_eq!(forced_rev.revision_id, "rev-0002");
    assert_eq!(forced_rev.kind, RevisionKind::ServicePromote);
    assert_eq!(forced_rev.actor, "sre-lead");
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 0);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 100);

    assert!(matches!(
        events.recv().await.unwrap(),
        DeploymentEvent::SlotStaged { .. }
    ));
    assert!(matches!(
        events.recv().await.unwrap(),
        DeploymentEvent::SlotPromoted { .. }
    ));
}

#[tokio::test]
async fn healthy_promote_and_manual_rollback_restores_previous_weights() {
    let mgr = DeploymentManager::in_memory();
    let cfg = sample_blue_green_config(None);
    mgr.sync_from_config(&cfg);

    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "blue", 1);
    checker.set_healthy("api", "green", 2);

    let promote_rev = mgr
        .promote_slot(
            "api",
            PromoteSlotRequest {
                slot: "green".to_owned(),
                force: false,
                actor: None,
                reason: Some("release v2.0".to_owned()),
                auto_rollback: None,
            },
            "operator",
            &checker,
        )
        .await
        .expect("healthy promote");

    assert_eq!(promote_rev.kind, RevisionKind::ServicePromote);
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 0);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 100);

    // Compile RuntimeSnapshot with authoritative weights
    let snap = RuntimeSnapshot::compile(
        &promote_rev.revision_id,
        1,
        cfg.clone(),
        &mgr.authoritative_weights(),
    )
    .expect("compile snapshot");
    assert_eq!(snap.services["api"].slots["blue"].weight, 0);
    assert_eq!(snap.services["api"].slots["green"].weight, 100);

    // Config reload does NOT overwrite authoritative operator weights
    mgr.sync_from_config(&cfg);
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 0);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 100);

    // Manual rollback without revision_id restores blue=100, green=0
    let rb_rev = mgr
        .rollback_service(
            "api",
            RollbackRequest {
                revision_id: None,
                actor: None,
                reason: Some("latency regression".to_owned()),
            },
            "oncall",
        )
        .await
        .expect("manual rollback");

    assert_eq!(rb_rev.kind, RevisionKind::ServiceRollback);
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 100);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 0);
    assert_eq!(
        mgr.get_deployment("api").unwrap().state,
        DeploymentState::RolledBack
    );
}

#[tokio::test]
async fn canary_shifts_and_rollback_to_specific_revision_id() {
    let mgr = DeploymentManager::in_memory();
    mgr.sync_from_config(&sample_blue_green_config(None));

    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "blue", 1);
    checker.set_healthy("api", "green", 1);

    // Shift 80/20
    let rev1 = mgr
        .shift_weights(
            "api",
            ShiftWeightsRequest {
                weights: BTreeMap::from([("blue".to_owned(), 80), ("green".to_owned(), 20)]),
                force: false,
                actor: None,
                reason: Some("canary 20%".to_owned()),
                auto_rollback: None,
            },
            "deployer",
            &checker,
        )
        .await
        .expect("shift 80/20");

    // Shift 50/50
    let rev2 = mgr
        .shift_weights(
            "api",
            ShiftWeightsRequest {
                weights: BTreeMap::from([("blue".to_owned(), 50), ("green".to_owned(), 50)]),
                force: false,
                actor: None,
                reason: Some("canary 50%".to_owned()),
                auto_rollback: None,
            },
            "deployer",
            &checker,
        )
        .await
        .expect("shift 50/50");
    assert_eq!(rev2.revision_id, "rev-0002");

    // Promote 0/100
    let rev3 = mgr
        .promote_slot(
            "api",
            PromoteSlotRequest {
                slot: "green".to_owned(),
                force: false,
                actor: None,
                reason: Some("full rollout".to_owned()),
                auto_rollback: None,
            },
            "deployer",
            &checker,
        )
        .await
        .expect("promote 0/100");
    assert_eq!(rev3.revision_id, "rev-0003");

    // Invalid weight sum must fail
    let sum_err = mgr
        .shift_weights(
            "api",
            ShiftWeightsRequest {
                weights: BTreeMap::from([("blue".to_owned(), 70), ("green".to_owned(), 20)]),
                ..ShiftWeightsRequest::default()
            },
            "deployer",
            &checker,
        )
        .await
        .expect_err("sum != 100 must fail");
    assert!(matches!(sum_err, VaelwayError::Deploy(_)));

    // Roll back directly to rev-0001 (80/20)
    let rb_rev = mgr
        .rollback_service(
            "api",
            RollbackRequest {
                revision_id: Some(rev1.revision_id.clone()),
                actor: None,
                reason: Some("revert to 20% canary".to_owned()),
            },
            "oncall",
        )
        .await
        .expect("rollback to rev-0001");

    assert_eq!(rb_rev.revision_id, "rev-0004");
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 80);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 20);
}

async fn await_auto_rollback_event(
    events: &mut tokio::sync::broadcast::Receiver<DeploymentEvent>,
) -> Option<(String, Option<String>, BTreeMap<String, u8>, String)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), events.recv()).await
            && let DeploymentEvent::AutoRolledBack {
                service,
                failed_slot,
                restored_weights,
                reason,
                ..
            } = ev
        {
            return Some((service, failed_slot, restored_weights, reason));
        }
    }
    None
}

#[tokio::test]
async fn auto_rollback_watcher_triggers_on_error_rate_breach() {
    let auto_cfg = AutoRollbackConfig {
        enabled: true,
        watch_window: ConfigDuration::from_secs(5),
        eval_interval: ConfigDuration::from_millis(20),
        error_rate_threshold: 0.25,
        min_requests: 10,
        consecutive_failures: 50,
    };
    let mgr = Arc::new(DeploymentManager::in_memory());
    mgr.sync_from_config(&sample_blue_green_config(Some(auto_cfg)));

    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "green", 1);

    let mut events = mgr.subscribe().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let watcher_handle = Arc::clone(&mgr).spawn_auto_rollback_watcher(shutdown_rx);

    mgr.promote_slot(
        "api",
        PromoteSlotRequest {
            slot: "green".to_owned(),
            force: false,
            actor: None,
            reason: None,
            auto_rollback: None,
        },
        "deployer",
        &checker,
    )
    .await
    .expect("promote with auto-rollback");

    let slot_gen = mgr.slot_generations()["api"]["green"];
    // Record 3 failures + 7 successes (30% >= 25%, total 10 >= 10), ending on success so
    // consecutive_failures == 0 and ONLY error_rate triggers.
    for _ in 0..3 {
        mgr.recorder()
            .record_5xx_or_failure("api", "green", slot_gen);
    }
    for _ in 0..7 {
        mgr.recorder().record_success("api", "green", slot_gen);
    }

    let (service, failed_slot, restored_weights, _) = await_auto_rollback_event(&mut events)
        .await
        .expect("expected AutoRolledBack on error-rate breach");
    assert_eq!(service, "api");
    assert_eq!(failed_slot.as_deref(), Some("green"));
    assert_eq!(restored_weights["blue"], 100);
    assert_eq!(restored_weights["green"], 0);
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 100);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 0);
    assert_eq!(
        mgr.get_deployment("api").unwrap().state,
        DeploymentState::RolledBack
    );

    let _ = shutdown_tx.send(true);
    watcher_handle.await.expect("watcher shutdown");
}

#[tokio::test]
async fn auto_rollback_watcher_triggers_on_consecutive_failures_breach() {
    // Total requests stay below min_requests, but consecutive failures hit threshold.
    let consec_cfg = AutoRollbackConfig {
        enabled: true,
        watch_window: ConfigDuration::from_secs(5),
        eval_interval: ConfigDuration::from_millis(20),
        error_rate_threshold: 0.90,
        min_requests: 100,
        consecutive_failures: 3,
    };
    let mgr = Arc::new(DeploymentManager::in_memory());
    mgr.sync_from_config(&sample_blue_green_config(Some(consec_cfg)));

    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "green", 1);

    let mut events = mgr.subscribe().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let watcher_handle = Arc::clone(&mgr).spawn_auto_rollback_watcher(shutdown_rx);

    mgr.promote_slot(
        "api",
        PromoteSlotRequest {
            slot: "green".to_owned(),
            force: false,
            actor: None,
            reason: Some("release v3".to_owned()),
            auto_rollback: None,
        },
        "deployer",
        &checker,
    )
    .await
    .expect("promote with consecutive failure policy");

    let slot_gen = mgr.slot_generations()["api"]["green"];
    for _ in 0..3 {
        mgr.recorder()
            .record_5xx_or_failure("api", "green", slot_gen);
    }

    let (service, failed_slot, restored_weights, reason) = await_auto_rollback_event(&mut events)
        .await
        .expect("expected AutoRolledBack on consecutive-failure breach");
    assert_eq!(service, "api");
    assert_eq!(failed_slot.as_deref(), Some("green"));
    assert_eq!(restored_weights["blue"], 100);
    assert_eq!(restored_weights["green"], 0);
    assert!(reason.contains("consecutive_failures=3/3"));
    assert_eq!(mgr.authoritative_weights()["api"]["blue"], 100);
    assert_eq!(mgr.authoritative_weights()["api"]["green"], 0);

    let _ = shutdown_tx.send(true);
    watcher_handle.await.expect("watcher shutdown");
}

#[tokio::test]
async fn watch_window_transitions_to_stable_when_healthy() {
    let auto_cfg = AutoRollbackConfig {
        enabled: true,
        watch_window: ConfigDuration::from_millis(60),
        eval_interval: ConfigDuration::from_millis(15),
        error_rate_threshold: 0.10,
        min_requests: 5,
        consecutive_failures: 3,
    };
    let mgr = Arc::new(DeploymentManager::in_memory());
    mgr.sync_from_config(&sample_blue_green_config(Some(auto_cfg)));

    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "green", 1);

    let mut events = mgr.subscribe().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let watcher_handle = Arc::clone(&mgr).spawn_auto_rollback_watcher(shutdown_rx);

    mgr.promote_slot(
        "api",
        PromoteSlotRequest {
            slot: "green".to_owned(),
            force: false,
            actor: None,
            reason: None,
            auto_rollback: None,
        },
        "deployer",
        &checker,
    )
    .await
    .expect("promote");

    assert_eq!(
        mgr.get_deployment("api").unwrap().state,
        DeploymentState::Watching
    );

    let slot_gen = mgr.slot_generations()["api"]["green"];
    for _ in 0..10 {
        mgr.recorder().record_success("api", "green", slot_gen);
    }

    let mut settled = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), events.recv()).await
            && let DeploymentEvent::WatchSettled { service, slot } = ev
        {
            assert_eq!(service, "api");
            assert_eq!(slot.as_deref(), Some("green"));
            settled = true;
            break;
        }
    }
    assert!(settled, "expected WatchSettled event");

    let view = mgr.get_deployment("api").unwrap();
    assert_eq!(view.state, DeploymentState::Stable);
    assert!(view.watch.is_none());
    assert_eq!(view.weights["green"], 100);
    assert_eq!(view.weights["blue"], 0);

    let _ = shutdown_tx.send(true);
    watcher_handle.await.expect("watcher shutdown");
}

#[tokio::test]
async fn disk_ledger_recovers_weights_revisions_and_sequence_across_restart() {
    let tmp = TempDir::new().expect("temp dir");
    let mut cfg = sample_blue_green_config(None);
    cfg.admin.enabled = true;
    cfg.admin
        .bearer_tokens
        .push(SecretString::new("super-secret-admin-token"));

    let checker = MockHealthChecker::default();
    checker.set_healthy("api", "green", 1);

    // Boot instance 1
    {
        let mgr = DeploymentManager::open(tmp.path()).expect("open ledger");
        mgr.sync_from_config(&cfg);

        let cfg_rev = mgr
            .record_config_revision(RevisionKind::Initial, "system", "boot", &cfg)
            .expect("record initial config");
        assert_eq!(cfg_rev.revision_id, "rev-0001");

        // Secret must be masked in API snapshot AND on disk
        let snap_str = cfg_rev.config_snapshot.as_ref().unwrap().to_string();
        assert!(!snap_str.contains("super-secret-admin-token"));
        assert!(snap_str.contains("[REDACTED]"));

        // In-process whole-config rollback preserves full unredacted config
        let restored_cfg = mgr
            .get_config_for_rollback(&cfg_rev.revision_id)
            .expect("get config for rollback");
        assert_eq!(
            restored_cfg.admin.bearer_tokens[0].expose(),
            "super-secret-admin-token"
        );

        let shift_rev = mgr
            .shift_weights(
                "api",
                ShiftWeightsRequest {
                    weights: BTreeMap::from([("blue".to_owned(), 70), ("green".to_owned(), 30)]),
                    force: false,
                    actor: None,
                    reason: Some("canary 30%".to_owned()),
                    auto_rollback: None,
                },
                "deployer",
                &checker,
            )
            .await
            .expect("shift 70/30");
        assert_eq!(shift_rev.revision_id, "rev-0002");
    }

    // Verify JSONL file on disk never leaked raw secret
    let jsonl_path = tmp.path().join("ledger").join("deployments.jsonl");
    let jsonl_contents = std::fs::read_to_string(&jsonl_path).expect("read deployments.jsonl");
    assert!(!jsonl_contents.contains("super-secret-admin-token"));
    assert!(tmp.path().join("ledger").join("state.json").exists());

    // Restart instance 2 from same state_dir
    {
        let mgr2 = DeploymentManager::open(tmp.path()).expect("reopen ledger");
        assert_eq!(
            mgr2.ledger().latest_revision_id().as_deref(),
            Some("rev-0002")
        );
        assert_eq!(mgr2.ledger().len(), 2);

        // Even after syncing static config (which still says blue=100, green=0),
        // recovered authoritative weights (70/30) MUST be preserved!
        mgr2.sync_from_config(&cfg);
        assert_eq!(mgr2.authoritative_weights()["api"]["blue"], 70);
        assert_eq!(mgr2.authoritative_weights()["api"]["green"], 30);

        let next_rev = mgr2
            .promote_slot(
                "api",
                PromoteSlotRequest {
                    slot: "green".to_owned(),
                    force: false,
                    actor: None,
                    reason: Some("complete rollout after restart".to_owned()),
                    auto_rollback: None,
                },
                "deployer",
                &checker,
            )
            .await
            .expect("promote after restart");
        assert_eq!(next_rev.revision_id, "rev-0003");

        let history = mgr2.ledger().list_revisions(Some(2), Some("api"));
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].revision_id, "rev-0003");
        assert_eq!(history[1].revision_id, "rev-0002");
    }

    // Also test trailing JSONL recovery if state.json was deleted before restart
    std::fs::remove_file(tmp.path().join("ledger").join("state.json")).unwrap();
    let ledger3 = DeploymentLedger::open(tmp.path()).expect("recover from jsonl alone");
    assert_eq!(ledger3.latest_revision_id().as_deref(), Some("rev-0003"));
    let recovered = ledger3.recovered_state();
    assert_eq!(recovered.weights["api"]["blue"], 0);
    assert_eq!(recovered.weights["api"]["green"], 100);
}

#[test]
fn outcome_recorder_tracks_and_prunes_generations() {
    let recorder = SlotOutcomeRecorder::new();
    recorder.register_window("api", "green", 1);
    recorder.register_window("api", "green", 2);

    recorder.record_5xx_or_failure("api", "green", 1);
    recorder.record_5xx_or_failure("api", "green", 2);
    recorder.record_5xx_or_failure("api", "green", 2);
    recorder.record_success("api", "green", 2);
    recorder.record_5xx_or_failure("api", "green", 2);

    let snap2 = recorder.snapshot_counts("api", "green", 2).unwrap();
    assert_eq!(snap2.total_requests, 4);
    assert_eq!(snap2.error_5xx, 3);
    assert_eq!(snap2.consecutive_failures, 1);

    let pruned = recorder.prune_old_generations("api", "green", 2);
    assert_eq!(pruned, 1);
    assert!(recorder.snapshot_counts("api", "green", 1).is_none());
    assert!(recorder.snapshot_counts("api", "green", 2).is_some());
}
