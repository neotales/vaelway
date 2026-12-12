//! Blue/Green deployment state machine, health gate, canary shifting, and auto-rollback watcher.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use vaelway_core::config::{AutoRollbackConfig, SlotConfig, UpstreamConfig, VaelwayConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{
    DeploymentState, DeploymentWatchStatus, PromoteSlotRequest, RevisionKind, RevisionRecord,
    RollbackRequest, ServiceDeploymentView, ShiftWeightsRequest, SlotHealthChecker,
    SlotHealthSummary, StageSlotRequest,
};

use crate::ledger::{DeploymentLedger, NewRevision};
use crate::recorder::SlotOutcomeRecorder;

const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;
const IDLE_WATCHER_POLL: Duration = Duration::from_secs(1);

/// Control-plane notification emitted by [`DeploymentManager`] whenever deployment state changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DeploymentEvent {
    /// New upstreams were staged into an inactive slot at weight `0`.
    SlotStaged {
        /// Service name.
        service: String,
        /// Staged slot name.
        slot: String,
        /// Ledger revision ID.
        revision_id: String,
    },
    /// Slot traffic weights were shifted across one or more slots.
    WeightsShifted {
        /// Service name.
        service: String,
        /// New authoritative slot weights.
        weights: BTreeMap<String, u8>,
        /// Ledger revision ID.
        revision_id: String,
    },
    /// Target slot was promoted to `100` traffic weight.
    SlotPromoted {
        /// Service name.
        service: String,
        /// Promoted slot name.
        slot: String,
        /// New authoritative slot weights.
        weights: BTreeMap<String, u8>,
        /// Ledger revision ID.
        revision_id: String,
    },
    /// Operator initiated a manual service-level rollback.
    RolledBack {
        /// Service name.
        service: String,
        /// Restored slot weights.
        weights: BTreeMap<String, u8>,
        /// Ledger revision ID.
        revision_id: String,
    },
    /// Auto-rollback watcher detected an error threshold breach and restored prior weights.
    AutoRolledBack {
        /// Service name.
        service: String,
        /// Slot under observation that breached thresholds.
        failed_slot: Option<String>,
        /// Restored slot weights.
        restored_weights: BTreeMap<String, u8>,
        /// Ledger revision ID.
        revision_id: String,
        /// Human-readable reason describing the breach.
        reason: String,
    },
    /// Auto-rollback watch window completed cleanly and transitioned to [`DeploymentState::Stable`].
    WatchSettled {
        /// Service name.
        service: String,
        /// Observed slot that completed the watch window cleanly.
        slot: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveWatch {
    previous_weights: BTreeMap<String, u8>,
    target_slot: String,
    generation: u64,
    watch_until: OffsetDateTime,
    next_eval_at: OffsetDateTime,
    config: AutoRollbackConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ServiceDeploymentEntry {
    state: DeploymentState,
    weights: BTreeMap<String, u8>,
    generations: BTreeMap<String, u64>,
    slots: BTreeMap<String, SlotConfig>,
    staged_upstreams: BTreeMap<String, Vec<UpstreamConfig>>,
    auto_rollback: Option<AutoRollbackConfig>,
    watch: Option<ActiveWatch>,
    last_stable_weights: Option<BTreeMap<String, u8>>,
    last_revision_id: Option<String>,
    updated_at: OffsetDateTime,
}

impl ServiceDeploymentEntry {
    fn to_view(&self, service: &str, recorder: &SlotOutcomeRecorder) -> ServiceDeploymentView {
        let mut slots = BTreeMap::new();
        for (slot_name, slot_cfg) in &self.slots {
            let weight = self.weights.get(slot_name).copied().unwrap_or(0);
            slots.insert(
                slot_name.clone(),
                SlotConfig {
                    weight,
                    upstreams: slot_cfg.upstreams.clone(),
                },
            );
        }

        let watch = self.watch.as_ref().map(|w| {
            let counts = recorder
                .snapshot_counts(service, &w.target_slot, w.generation)
                .unwrap_or_default();
            DeploymentWatchStatus {
                service: service.to_owned(),
                active_slot: Some(w.target_slot.clone()),
                watch_until: Some(w.watch_until),
                error_rate_threshold: w.config.error_rate_threshold,
                total_requests: counts.total_requests,
                error_5xx: counts.error_5xx,
                consecutive_failures: counts.consecutive_failures,
            }
        });

        ServiceDeploymentView {
            service: service.to_owned(),
            state: self.state,
            weights: self.weights.clone(),
            slots,
            watch,
            last_revision_id: self.last_revision_id.clone(),
            updated_at: self.updated_at,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ManagerState {
    services: BTreeMap<String, ServiceDeploymentEntry>,
}

/// Orchestrates Blue/Green deployment slots, health gates, canary weight shifting,
/// automatic error-rate rollbacks, and persistent revision history.
#[derive(Debug)]
pub struct DeploymentManager {
    ledger: Arc<DeploymentLedger>,
    recorder: SlotOutcomeRecorder,
    state: RwLock<ManagerState>,
    mutation_lock: AsyncMutex<()>,
    // Lock order: async mutation_lock (when needed), commit_lock, state, ledger.
    // Synchronous config writers must share this boundary with deployment commits:
    // a snapshot must never be appended between another commit and its publication.
    // Never hold this lock across an await (health checks use mutation_lock only).
    commit_lock: Mutex<()>,
    events_tx: Option<broadcast::Sender<DeploymentEvent>>,
    watch_notify: Notify,
}

impl DeploymentManager {
    /// Creates an ephemeral in-memory [`DeploymentManager`] for unit tests.
    pub fn in_memory() -> Self {
        Self::with_ledger(Arc::new(DeploymentLedger::in_memory()))
    }

    /// Opens or initializes a disk-backed [`DeploymentManager`] under `state_dir`.
    ///
    /// Recovers persisted revision history, authoritative slot weights, and generation counters
    /// from `<state_dir>/ledger/`.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, VaelwayError> {
        let ledger = Arc::new(DeploymentLedger::open(state_dir)?);
        Ok(Self::with_ledger(ledger))
    }

    /// Constructs a [`DeploymentManager`] backed by an existing [`DeploymentLedger`].
    pub fn with_ledger(ledger: Arc<DeploymentLedger>) -> Self {
        let recovered = ledger.recovered_state();
        let now = OffsetDateTime::now_utc();
        let mut services = BTreeMap::new();

        for (svc_name, weights) in recovered.weights {
            let generations = recovered
                .generations
                .get(&svc_name)
                .cloned()
                .unwrap_or_else(|| weights.keys().map(|k| (k.clone(), 1)).collect());
            let mut state = recovered
                .states
                .get(&svc_name)
                .copied()
                .unwrap_or(DeploymentState::Stable);
            if state == DeploymentState::Watching {
                state = DeploymentState::Stable;
            }
            let slots = weights
                .iter()
                .map(|(slot_name, &weight)| {
                    (
                        slot_name.clone(),
                        SlotConfig {
                            weight,
                            upstreams: recovered
                                .staged_upstreams
                                .get(&svc_name)
                                .and_then(|slots| slots.get(slot_name))
                                .cloned()
                                .unwrap_or_default(),
                        },
                    )
                })
                .collect();

            services.insert(
                svc_name.clone(),
                ServiceDeploymentEntry {
                    state,
                    weights,
                    generations,
                    slots,
                    staged_upstreams: recovered
                        .staged_upstreams
                        .get(&svc_name)
                        .cloned()
                        .unwrap_or_default(),
                    auto_rollback: None,
                    watch: None,
                    last_stable_weights: None,
                    last_revision_id: recovered.last_service_revisions.get(&svc_name).cloned(),
                    updated_at: now,
                },
            );
        }

        let state = recovered
            .deployment_snapshot
            .and_then(|snapshot| serde_json::from_value(snapshot).ok())
            .unwrap_or(ManagerState { services });
        let recorder = SlotOutcomeRecorder::new();
        for (service, entry) in &state.services {
            if let Some(watch) = &entry.watch {
                recorder.register_window(service, watch.target_slot.clone(), watch.generation);
            }
        }
        let (tx, _) = broadcast::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);
        Self {
            ledger,
            recorder,
            state: RwLock::new(state),
            mutation_lock: AsyncMutex::new(()),
            commit_lock: Mutex::new(()),
            events_tx: Some(tx),
            watch_notify: Notify::new(),
        }
    }

    /// Replaces the event broadcast sender used to notify subscribers of deployment mutations.
    #[must_use]
    pub fn with_event_sender(mut self, sender: Option<broadcast::Sender<DeploymentEvent>>) -> Self {
        self.events_tx = sender;
        self
    }

    /// Replaces the [`SlotOutcomeRecorder`] used to read live error rates during watch windows.
    #[must_use]
    pub fn with_recorder(mut self, recorder: SlotOutcomeRecorder) -> Self {
        self.recorder = recorder;
        self
    }

    /// Returns a reference to the backing [`DeploymentLedger`].
    pub fn ledger(&self) -> &Arc<DeploymentLedger> {
        &self.ledger
    }

    /// Returns a reference to the shared [`SlotOutcomeRecorder`].
    pub fn recorder(&self) -> &SlotOutcomeRecorder {
        &self.recorder
    }

    /// Subscribes to [`DeploymentEvent`] notifications if an event channel is configured.
    pub fn subscribe(&self) -> Option<broadcast::Receiver<DeploymentEvent>> {
        self.events_tx.as_ref().map(broadcast::Sender::subscribe)
    }

    /// Synchronizes service and slot membership from `config` while **preserving** authoritative
    /// operator weights, staged upstreams, and active watch windows for already-managed services.
    pub fn sync_from_config(&self, config: &VaelwayConfig) {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = OffsetDateTime::now_utc();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        for (svc_name, svc_cfg) in &config.services {
            let config_slots = normalize_config_slots(svc_cfg);

            if let Some(entry) = guard.services.get_mut(svc_name) {
                entry.auto_rollback.clone_from(&svc_cfg.auto_rollback);

                let mut merged_slots = BTreeMap::new();
                for (slot_name, cfg_slot) in config_slots {
                    let total: u16 = entry.weights.values().copied().map(u16::from).sum();
                    let initial_weight = if entry.state == DeploymentState::Unconfigured
                        && total == 0
                        && u16::from(cfg_slot.weight) <= 100
                    {
                        cfg_slot.weight
                    } else {
                        0
                    };
                    let weight = *entry
                        .weights
                        .entry(slot_name.clone())
                        .or_insert(initial_weight);
                    if initial_weight > 0 && weight == initial_weight {
                        entry.last_stable_weights = Some(entry.weights.clone());
                    }
                    entry.generations.entry(slot_name.clone()).or_insert(1);
                    let upstreams = entry
                        .staged_upstreams
                        .get(&slot_name)
                        .cloned()
                        .unwrap_or(cfg_slot.upstreams);
                    merged_slots.insert(slot_name, SlotConfig { weight, upstreams });
                }

                // Preserve any API-staged slots not yet declared in static/Docker config.
                for (staged_slot, staged_upstreams) in &entry.staged_upstreams {
                    if !merged_slots.contains_key(staged_slot) {
                        let weight = *entry.weights.entry(staged_slot.clone()).or_insert(0);
                        entry.generations.entry(staged_slot.clone()).or_insert(1);
                        merged_slots.insert(
                            staged_slot.clone(),
                            SlotConfig {
                                weight,
                                upstreams: staged_upstreams.clone(),
                            },
                        );
                    }
                }

                // Remove non-staged zero-weight slots that were deleted from config.
                entry.weights.retain(|slot_name, weight| {
                    merged_slots.contains_key(slot_name)
                        || *weight > 0
                        || entry.staged_upstreams.contains_key(slot_name)
                });
                for (slot_name, &weight) in &entry.weights {
                    if !merged_slots.contains_key(slot_name)
                        && let Some(existing) = entry.slots.get(slot_name)
                    {
                        merged_slots.insert(
                            slot_name.clone(),
                            SlotConfig {
                                weight,
                                upstreams: existing.upstreams.clone(),
                            },
                        );
                    }
                }

                entry.slots = merged_slots;
                entry.updated_at = now;
                record_weight_metrics(svc_name, &entry.weights);
            } else {
                let mut weights = BTreeMap::new();
                let mut generations = BTreeMap::new();
                for (slot_name, slot_cfg) in &config_slots {
                    weights.insert(slot_name.clone(), slot_cfg.weight);
                    generations.insert(slot_name.clone(), 1);
                }
                record_weight_metrics(svc_name, &weights);

                guard.services.insert(
                    svc_name.clone(),
                    ServiceDeploymentEntry {
                        state: DeploymentState::Unconfigured,
                        weights,
                        generations,
                        slots: config_slots,
                        staged_upstreams: BTreeMap::new(),
                        auto_rollback: svc_cfg.auto_rollback.clone(),
                        watch: None,
                        last_stable_weights: None,
                        last_revision_id: None,
                        updated_at: now,
                    },
                );
            }
        }
    }

    /// Returns authoritative slot weights per service, ready for `RuntimeSnapshot::compile`.
    pub fn authoritative_weights(&self) -> BTreeMap<String, BTreeMap<String, u8>> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .services
            .iter()
            .map(|(svc, entry)| (svc.clone(), entry.weights.clone()))
            .collect()
    }

    /// Returns current per-slot generation counters per service.
    pub fn slot_generations(&self) -> BTreeMap<String, BTreeMap<String, u64>> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .services
            .iter()
            .map(|(svc, entry)| (svc.clone(), entry.generations.clone()))
            .collect()
    }

    /// Returns API-staged upstream overrides per `(service, slot)` so runtime snapshot
    /// compilation merges staged endpoints into the active config.
    pub fn staged_upstreams(&self) -> BTreeMap<String, BTreeMap<String, Vec<UpstreamConfig>>> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .services
            .iter()
            .filter(|(_, entry)| !entry.staged_upstreams.is_empty())
            .map(|(svc, entry)| (svc.clone(), entry.staged_upstreams.clone()))
            .collect()
    }

    /// Stages new `upstreams` into an inactive or new slot at weight `0` and records a revision.
    pub async fn stage_slot(
        &self,
        service: &str,
        req: StageSlotRequest,
        actor: &str,
    ) -> Result<RevisionRecord, VaelwayError> {
        let _mutation = self.mutation_lock.lock().await;
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let slot_name = req.slot.trim().to_owned();
        if slot_name.is_empty() {
            return Err(VaelwayError::Deploy(
                "staged slot name cannot be empty".to_owned(),
            ));
        }
        if req.upstreams.is_empty() {
            return Err(VaelwayError::Deploy(format!(
                "cannot stage slot '{slot_name}' on service '{service}' with empty upstreams"
            )));
        }
        if req.upstreams.iter().any(|u| u.address.trim().is_empty()) {
            return Err(VaelwayError::Deploy(format!(
                "staged upstream address cannot be empty for '{service}.{slot_name}'"
            )));
        }

        let resolved_actor = resolve_actor(req.actor.as_deref(), actor);
        let reason = resolve_reason(req.reason.as_deref(), || {
            format!(
                "stage slot '{slot_name}' with {} upstream(s)",
                req.upstreams.len()
            )
        });

        let (prev_weights, new_weights, new_state, gens, mut candidate) = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let mut entry =
                guard.services.get(service).cloned().ok_or_else(|| {
                    VaelwayError::NotFound(format!("service '{service}' not found"))
                })?;

            let existing_weight = entry.weights.get(&slot_name).copied().unwrap_or(0);
            if existing_weight > 0 {
                return Err(VaelwayError::Conflict(format!(
                    "cannot stage into slot '{slot_name}' of service '{service}' while weight is {existing_weight} (> 0)"
                )));
            }

            let prev_weights = entry.weights.clone();
            entry.weights.insert(slot_name.clone(), 0);
            let slot_gen = entry.generations.entry(slot_name.clone()).or_insert(0);
            *slot_gen = slot_gen.saturating_add(1);

            entry
                .staged_upstreams
                .insert(slot_name.clone(), req.upstreams.clone());
            entry.slots.insert(
                slot_name.clone(),
                SlotConfig {
                    weight: 0,
                    upstreams: req.upstreams,
                },
            );
            if entry.state != DeploymentState::Watching {
                entry.state = DeploymentState::Staged;
            }
            entry.updated_at = OffsetDateTime::now_utc();

            (
                prev_weights,
                entry.weights.clone(),
                entry.state,
                entry.generations.clone(),
                entry,
            )
        };

        let revision = self.ledger.append_revision(
            NewRevision {
                deployment_snapshot: Some(self.snapshot_with_entry(service, &candidate)?),
                kind: RevisionKind::ServiceStage,
                actor: resolved_actor,
                reason,
                service: Some(service.to_owned()),
                previous_weights: Some(prev_weights),
                new_weights: Some(new_weights.clone()),
                config: None,
            },
            Some((new_state, gens)),
        )?;

        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            candidate.last_revision_id = Some(revision.revision_id.clone());
            guard.services.insert(service.to_owned(), candidate);
        }

        record_weight_metrics(service, &new_weights);
        self.emit_event(DeploymentEvent::SlotStaged {
            service: service.to_owned(),
            slot: slot_name,
            revision_id: revision.revision_id.clone(),
        });

        Ok(revision)
    }

    /// Shifts traffic weights across a service's slots after running the pre-shift health gate.
    pub async fn shift_weights(
        &self,
        service: &str,
        req: ShiftWeightsRequest,
        actor: &str,
        health_checker: &dyn SlotHealthChecker,
    ) -> Result<RevisionRecord, VaelwayError> {
        let _mutation = self.mutation_lock.lock().await;

        if req.weights.is_empty() {
            return Err(VaelwayError::Deploy(
                "shift weights map cannot be empty".to_owned(),
            ));
        }
        if let Some(ref cfg) = req.auto_rollback {
            validate_auto_rollback_config(cfg)?;
        }

        let (prev_weights, target_weights, slots_to_check, effective_rollback) = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .services
                .get(service)
                .ok_or_else(|| VaelwayError::NotFound(format!("service '{service}' not found")))?;

            let mut weight_sum: u32 = 0;
            for (slot_name, &w) in &req.weights {
                if !entry.slots.contains_key(slot_name) {
                    return Err(VaelwayError::NotFound(format!(
                        "slot '{slot_name}' not found in service '{service}'"
                    )));
                }
                if w > 100 {
                    return Err(VaelwayError::Deploy(format!(
                        "slot '{slot_name}' weight {w} exceeds maximum 100"
                    )));
                }
                weight_sum += u32::from(w);
            }
            if weight_sum != 100 {
                return Err(VaelwayError::Deploy(format!(
                    "slot weights for service '{service}' must sum to 100 (got {weight_sum})"
                )));
            }

            let mut target_weights = BTreeMap::new();
            for slot_name in entry.slots.keys() {
                let w = req.weights.get(slot_name).copied().unwrap_or(0);
                if w > 0
                    && entry
                        .slots
                        .get(slot_name)
                        .is_none_or(|s| s.upstreams.is_empty())
                {
                    return Err(VaelwayError::Deploy(format!(
                        "slot '{slot_name}' in service '{service}' cannot receive weight {w} with no upstreams"
                    )));
                }
                target_weights.insert(slot_name.clone(), w);
            }

            let slots_to_check: Vec<String> = if req.force {
                Vec::new()
            } else {
                target_weights
                    .iter()
                    .filter_map(|(slot_name, &new_w)| {
                        let old_w = entry.weights.get(slot_name).copied().unwrap_or(0);
                        (new_w > 0 && new_w > old_w).then(|| slot_name.clone())
                    })
                    .collect()
            };

            let effective_rollback = req
                .auto_rollback
                .clone()
                .or_else(|| entry.auto_rollback.clone());
            if let Some(ref cfg) = effective_rollback {
                validate_auto_rollback_config(cfg)?;
            }

            (
                entry.weights.clone(),
                target_weights,
                slots_to_check,
                effective_rollback,
            )
        };

        for slot_name in &slots_to_check {
            run_health_gate(health_checker, service, slot_name).await?;
        }

        let resolved_actor = resolve_actor(req.actor.as_deref(), actor);
        let reason = resolve_reason(req.reason.as_deref(), || {
            format!("shift weights for service '{service}'")
        });

        let watch_target = select_watch_target(&prev_weights, &target_weights);

        self.commit_weight_transition(TransitionParams {
            service,
            kind: RevisionKind::ServiceShift,
            actor: resolved_actor,
            reason,
            target_weights,
            watch_target,
            auto_rollback: effective_rollback,
            promoted_slot: None,
        })
    }

    /// Promotes `req.slot` to `100` traffic weight (setting all other slots to `0`)
    /// after passing the [`SlotHealthChecker`] gate unless `req.force` is `true`.
    pub async fn promote_slot(
        &self,
        service: &str,
        req: PromoteSlotRequest,
        actor: &str,
        health_checker: &dyn SlotHealthChecker,
    ) -> Result<RevisionRecord, VaelwayError> {
        let _mutation = self.mutation_lock.lock().await;

        let target_slot = req.slot.trim().to_owned();
        if target_slot.is_empty() {
            return Err(VaelwayError::Deploy(
                "promote slot name cannot be empty".to_owned(),
            ));
        }
        if let Some(ref cfg) = req.auto_rollback {
            validate_auto_rollback_config(cfg)?;
        }

        let (target_weights, effective_rollback) = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .services
                .get(service)
                .ok_or_else(|| VaelwayError::NotFound(format!("service '{service}' not found")))?;

            let Some(slot_cfg) = entry.slots.get(&target_slot) else {
                return Err(VaelwayError::NotFound(format!(
                    "slot '{target_slot}' not found in service '{service}'"
                )));
            };
            if slot_cfg.upstreams.is_empty() {
                return Err(VaelwayError::Deploy(format!(
                    "slot '{target_slot}' in service '{service}' cannot be promoted with no upstreams"
                )));
            }

            let mut target_weights = BTreeMap::new();
            for slot_name in entry.slots.keys() {
                target_weights.insert(
                    slot_name.clone(),
                    if slot_name == &target_slot { 100 } else { 0 },
                );
            }

            let effective_rollback = req
                .auto_rollback
                .clone()
                .or_else(|| entry.auto_rollback.clone());
            if let Some(ref cfg) = effective_rollback {
                validate_auto_rollback_config(cfg)?;
            }

            (target_weights, effective_rollback)
        };

        if !req.force {
            run_health_gate(health_checker, service, &target_slot).await?;
        }

        let resolved_actor = resolve_actor(req.actor.as_deref(), actor);
        let reason = resolve_reason(req.reason.as_deref(), || {
            format!("promote slot '{target_slot}' to 100%")
        });

        self.commit_weight_transition(TransitionParams {
            service,
            kind: RevisionKind::ServicePromote,
            actor: resolved_actor,
            reason,
            target_weights,
            watch_target: Some(target_slot.clone()),
            auto_rollback: effective_rollback,
            promoted_slot: Some(target_slot),
        })
    }

    /// Manually rolls back a service to its previous stable weights or to a specific
    /// historical `revision_id`.
    pub async fn rollback_service(
        &self,
        service: &str,
        req: RollbackRequest,
        actor: &str,
    ) -> Result<RevisionRecord, VaelwayError> {
        let _mutation = self.mutation_lock.lock().await;
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let resolved_actor = resolve_actor(req.actor.as_deref(), actor);
        let reason = resolve_reason(req.reason.as_deref(), || match &req.revision_id {
            Some(rev) => format!("manual rollback to {rev}"),
            None => "manual rollback to previous weights".to_owned(),
        });

        let (prev_weights, restored_weights, old_watch, new_gens) =
            self.prepare_manual_rollback(service, req.revision_id.as_deref())?;

        let mut candidate = self.entry_clone(service)?;
        candidate.weights = restored_weights.clone();
        candidate.generations = new_gens.clone();
        candidate.watch = None;
        candidate.state = DeploymentState::RolledBack;
        let revision = self.ledger.append_revision(
            NewRevision {
                deployment_snapshot: Some(self.snapshot_with_entry(service, &candidate)?),
                kind: RevisionKind::ServiceRollback,
                actor: resolved_actor,
                reason,
                service: Some(service.to_owned()),
                previous_weights: Some(prev_weights),
                new_weights: Some(restored_weights.clone()),
                config: None,
            },
            Some((DeploymentState::RolledBack, new_gens.clone())),
        )?;
        if let Some(w) = old_watch {
            self.recorder
                .remove_window(service, &w.target_slot, w.generation);
        }

        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.services.get_mut(service) {
                entry.weights = restored_weights.clone();
                entry.generations = new_gens;
                entry.watch = None;
                entry.state = DeploymentState::RolledBack;
                entry.last_revision_id = Some(revision.revision_id.clone());
                entry.updated_at = OffsetDateTime::now_utc();
            }
        }

        record_weight_metrics(service, &restored_weights);
        metrics::counter!(
            "vaelway_deploy_rollbacks_total",
            "service" => service.to_owned(),
            "reason" => "manual"
        )
        .increment(1);

        self.emit_event(DeploymentEvent::RolledBack {
            service: service.to_owned(),
            weights: restored_weights,
            revision_id: revision.revision_id.clone(),
        });

        Ok(revision)
    }

    fn prepare_manual_rollback(
        &self,
        service: &str,
        revision_id: Option<&str>,
    ) -> Result<PreparedRollback, VaelwayError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .services
            .get(service)
            .ok_or_else(|| VaelwayError::NotFound(format!("service '{service}' not found")))?;

        let raw_target = if let Some(rev_id) = revision_id {
            let rev = self
                .ledger
                .get_revision(rev_id)
                .ok_or_else(|| VaelwayError::NotFound(format!("revision '{rev_id}' not found")))?;
            if rev.service.as_deref() != Some(service) {
                return Err(VaelwayError::Deploy(format!(
                    "revision '{rev_id}' does not belong to service '{service}'"
                )));
            }
            rev.new_weights.ok_or_else(|| {
                VaelwayError::Deploy(format!("revision '{rev_id}' does not record slot weights"))
            })?
        } else if let Some(ref active_watch) = entry.watch {
            active_watch.previous_weights.clone()
        } else if let Some(ref last_stable) = entry.last_stable_weights
            && last_stable != &entry.weights
        {
            last_stable.clone()
        } else {
            self.ledger
                .find_previous_weights_for_service(service, &entry.weights)
                .ok_or_else(|| {
                    VaelwayError::Conflict(format!(
                        "no previous weights available to roll back service '{service}'"
                    ))
                })?
        };

        let restored_weights = validate_restored_weights(service, entry, &raw_target)?;
        let new_gens =
            bump_changed_generations(&entry.generations, &entry.weights, &restored_weights);

        Ok((
            entry.weights.clone(),
            restored_weights,
            entry.watch.clone(),
            new_gens,
        ))
    }

    /// Records a whole-configuration revision (e.g., `Initial`, `ConfigApply`, `ConfigReload`,
    /// `ConfigRollback`) into the immutable ledger while masking secrets in the API snapshot.
    pub fn record_config_revision(
        &self,
        kind: RevisionKind,
        actor: &str,
        reason: &str,
        config: &VaelwayConfig,
    ) -> Result<RevisionRecord, VaelwayError> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ledger.append_revision(
            NewRevision {
                deployment_snapshot: Some(
                    serde_json::to_value(
                        &*self.state.read().unwrap_or_else(PoisonError::into_inner),
                    )
                    .map_err(|err| VaelwayError::Deploy(err.to_string()))?,
                ),
                kind,
                actor: actor.to_owned(),
                reason: reason.to_owned(),
                service: None,
                previous_weights: None,
                new_weights: None,
                config: Some(config.clone()),
            },
            None,
        )
    }

    /// Retrieves a historical [`VaelwayConfig`] by `revision_id` for whole-config rollback.
    pub fn get_config_for_rollback(
        &self,
        revision_id: &str,
    ) -> Result<VaelwayConfig, VaelwayError> {
        self.ledger.get_config_for_rollback(revision_id)
    }

    /// Restores historical config and authoritative deployment membership as one ledger commit.
    /// Redacted durable credentials are resolved against the live configuration.
    pub fn restore_from_revision(
        &self,
        revision_id: &str,
        live_config: &VaelwayConfig,
        actor: &str,
        reason: &str,
    ) -> Result<(VaelwayConfig, RevisionRecord), VaelwayError> {
        let _mutation = self.mutation_lock.try_lock().map_err(|_| {
            VaelwayError::Conflict("deployment mutation in progress; retry restoration".to_owned())
        })?;
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let historical = self
            .ledger
            .get_revision(revision_id)
            .ok_or_else(|| VaelwayError::NotFound(format!("revision '{revision_id}' not found")))?;
        let mut config = self.ledger.get_config_for_rollback(revision_id)?;
        config.preserve_redacted_secrets_from(live_config);
        let mut proposed: ManagerState = if let Some(snapshot) = historical.deployment_snapshot {
            serde_json::from_value(snapshot).map_err(|err| VaelwayError::Deploy(err.to_string()))?
        } else {
            return Err(VaelwayError::Deploy(
                "revision lacks authoritative deployment recovery metadata".to_owned(),
            ));
        };
        // A historical watch's counters cannot be recovered; restore its stable weights
        // without pretending its old observation window is still live.
        for (service, entry) in &mut proposed.services {
            entry.watch = None;
            entry.state = DeploymentState::RolledBack;
            if let Some(cfg) = config.services.get_mut(service) {
                for (slot, upstreams) in &entry.staged_upstreams {
                    cfg.slots
                        .entry(slot.clone())
                        .or_default()
                        .upstreams
                        .clone_from(upstreams);
                }
                for (slot, weight) in &entry.weights {
                    if let Some(cfg_slot) = cfg.slots.get_mut(slot) {
                        cfg_slot.weight = *weight;
                    }
                }
            }
        }
        config.validate().map_err(VaelwayError::Validation)?;
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let revision = self.ledger.append_revision(
            NewRevision {
                kind: RevisionKind::ConfigRollback,
                actor: actor.to_owned(),
                reason: reason.to_owned(),
                service: None,
                previous_weights: None,
                new_weights: None,
                config: Some(config.clone()),
                deployment_snapshot: Some(
                    serde_json::to_value(&proposed)
                        .map_err(|err| VaelwayError::Deploy(err.to_string()))?,
                ),
            },
            None,
        )?;
        for (service, entry) in &guard.services {
            if let Some(watch) = &entry.watch {
                self.recorder
                    .remove_window(service, &watch.target_slot, watch.generation);
            }
        }
        *guard = proposed;
        Ok((config, revision))
    }

    fn entry_clone(&self, service: &str) -> Result<ServiceDeploymentEntry, VaelwayError> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .services
            .get(service)
            .cloned()
            .ok_or_else(|| VaelwayError::NotFound(format!("service '{service}' not found")))
    }

    fn snapshot_with_entry(
        &self,
        service: &str,
        entry: &ServiceDeploymentEntry,
    ) -> Result<serde_json::Value, VaelwayError> {
        let mut proposed = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        proposed.services.insert(service.to_owned(), entry.clone());
        serde_json::to_value(proposed).map_err(|err| VaelwayError::Deploy(err.to_string()))
    }

    /// Returns a read-only deployment view for every managed service.
    pub fn list_deployments(&self) -> Vec<ServiceDeploymentView> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .services
            .iter()
            .map(|(svc, entry)| entry.to_view(svc, &self.recorder))
            .collect()
    }

    /// Returns a read-only deployment view for `service`, if managed.
    pub fn get_deployment(&self, service: &str) -> Option<ServiceDeploymentView> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .services
            .get(service)
            .map(|entry| entry.to_view(service, &self.recorder))
    }

    /// Spawns the background auto-rollback watcher loop until `shutdown` signals `true`
    /// or its sender is dropped.
    pub fn spawn_auto_rollback_watcher(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }

                let sleep_dur = self.next_watcher_sleep();
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    () = self.watch_notify.notified() => {}
                    () = tokio::time::sleep(sleep_dur) => {}
                }

                if *shutdown.borrow() {
                    break;
                }

                self.evaluate_watches().await;
            }
        })
    }

    /// Evaluates all services currently in [`DeploymentState::Watching`], triggering atomic
    /// auto-rollback on error threshold breach or settling cleanly to [`DeploymentState::Stable`]
    /// once `watch_until` elapses.
    pub async fn evaluate_watches(&self) {
        let _mutation = self.mutation_lock.lock().await;
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = OffsetDateTime::now_utc();

        let candidates: Vec<(String, ActiveWatch)> = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            guard
                .services
                .iter()
                .filter_map(|(svc, entry)| {
                    if entry.state != DeploymentState::Watching {
                        return None;
                    }
                    let watch = entry.watch.as_ref()?;
                    if now >= watch.next_eval_at || now >= watch.watch_until {
                        Some((svc.clone(), watch.clone()))
                    } else {
                        None
                    }
                })
                .collect()
        };

        for (svc_name, watch) in candidates {
            let counts = self
                .recorder
                .snapshot_counts(&svc_name, &watch.target_slot, watch.generation)
                .unwrap_or_default();

            let consecutive_breach = watch.config.consecutive_failures > 0
                && counts.consecutive_failures >= watch.config.consecutive_failures;
            let error_rate = counts.error_rate();
            let rate_breach = counts.total_requests >= watch.config.min_requests
                && error_rate >= watch.config.error_rate_threshold;

            if consecutive_breach || rate_breach {
                let reason = format!(
                    "auto_rollback: slot '{}' breached thresholds (consecutive_failures={}/{}, error_rate={:.4}/{:.4}, errors={}/{})",
                    watch.target_slot,
                    counts.consecutive_failures,
                    watch.config.consecutive_failures,
                    error_rate,
                    watch.config.error_rate_threshold,
                    counts.error_5xx,
                    counts.total_requests,
                );
                if let Err(err) = self.perform_auto_rollback(&svc_name, &watch, reason) {
                    warn!(service = %svc_name, error = %err, "auto-rollback persistence failed");
                }
            } else if now >= watch.watch_until {
                if let Err(err) = self.settle_watch_window(&svc_name, &watch) {
                    warn!(service = %svc_name, error = %err, "failed to persist watch settle state");
                }
            } else {
                let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.services.get_mut(&svc_name)
                    && let Some(active) = entry.watch.as_mut()
                {
                    active.next_eval_at = now + watch.config.eval_interval.as_duration();
                }
            }
        }
    }

    fn next_watcher_sleep(&self) -> Duration {
        let now = OffsetDateTime::now_utc();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let earliest = guard
            .services
            .values()
            .filter_map(|entry| entry.watch.as_ref())
            .map(|w| w.next_eval_at.min(w.watch_until))
            .min();

        match earliest {
            Some(target) => {
                if target <= now {
                    Duration::from_millis(1)
                } else {
                    let delta = target - now;
                    Duration::try_from(delta)
                        .unwrap_or(Duration::from_millis(1))
                        .max(Duration::from_millis(1))
                }
            }
            None => IDLE_WATCHER_POLL,
        }
    }

    fn commit_weight_transition(
        &self,
        params: TransitionParams<'_>,
    ) -> Result<RevisionRecord, VaelwayError> {
        let _commit = self
            .commit_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let TransitionParams {
            service,
            kind,
            actor,
            reason,
            target_weights,
            watch_target,
            auto_rollback,
            promoted_slot,
        } = params;

        let now = OffsetDateTime::now_utc();
        let (prev_weights, old_watch, new_gens, new_state, watch_setup) =
            self.prepare_transition(service, &target_weights, watch_target, auto_rollback, now)?;

        let mut candidate = self.entry_clone(service)?;
        if prev_weights != target_weights {
            candidate.last_stable_weights = Some(prev_weights.clone());
        }
        candidate.weights = target_weights.clone();
        candidate.generations = new_gens.clone();
        candidate.watch.clone_from(&watch_setup);
        candidate.state = new_state;
        candidate.updated_at = now;
        let revision = self.ledger.append_revision(
            NewRevision {
                deployment_snapshot: Some(self.snapshot_with_entry(service, &candidate)?),
                kind,
                actor,
                reason,
                service: Some(service.to_owned()),
                previous_weights: Some(prev_weights.clone()),
                new_weights: Some(target_weights.clone()),
                config: None,
            },
            Some((new_state, new_gens.clone())),
        )?;

        if let Some(prev_w) = old_watch {
            self.recorder
                .remove_window(service, &prev_w.target_slot, prev_w.generation);
        }
        if let Some(ref w) = watch_setup {
            self.recorder
                .register_window(service, w.target_slot.clone(), w.generation);
            self.recorder
                .prune_old_generations(service, &w.target_slot, w.generation);
        }

        let started_watch = watch_setup.is_some();
        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.services.get_mut(service) {
                if prev_weights != target_weights {
                    entry.last_stable_weights = Some(prev_weights);
                }
                entry.weights = target_weights.clone();
                entry.generations = new_gens;
                entry.watch = watch_setup;
                entry.state = new_state;
                entry.last_revision_id = Some(revision.revision_id.clone());
                entry.updated_at = now;
            }
        }

        record_weight_metrics(service, &target_weights);
        if started_watch {
            self.watch_notify.notify_waiters();
        }

        let event = match promoted_slot {
            Some(slot) => DeploymentEvent::SlotPromoted {
                service: service.to_owned(),
                slot,
                weights: target_weights,
                revision_id: revision.revision_id.clone(),
            },
            None => DeploymentEvent::WeightsShifted {
                service: service.to_owned(),
                weights: target_weights,
                revision_id: revision.revision_id.clone(),
            },
        };
        self.emit_event(event);

        Ok(revision)
    }

    fn prepare_transition(
        &self,
        service: &str,
        target_weights: &BTreeMap<String, u8>,
        watch_target: Option<String>,
        auto_rollback: Option<AutoRollbackConfig>,
        now: OffsetDateTime,
    ) -> Result<PreparedTransition, VaelwayError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .services
            .get(service)
            .ok_or_else(|| VaelwayError::NotFound(format!("service '{service}' not found")))?;

        let prev_weights = entry.weights.clone();
        let new_gens = bump_changed_generations(&entry.generations, &prev_weights, target_weights);

        let watch_setup = match (auto_rollback, watch_target) {
            (Some(cfg), Some(target_slot)) if cfg.enabled => {
                let target_gen = new_gens.get(&target_slot).copied().unwrap_or(1);
                let eval_dur = cfg.eval_interval.as_duration();
                let watch_dur = cfg.watch_window.as_duration();
                Some(ActiveWatch {
                    previous_weights: prev_weights.clone(),
                    target_slot,
                    generation: target_gen,
                    watch_until: now + watch_dur,
                    next_eval_at: now + eval_dur,
                    config: cfg,
                })
            }
            _ => None,
        };

        let new_state = if watch_setup.is_some() {
            DeploymentState::Watching
        } else {
            DeploymentState::Stable
        };

        Ok((
            prev_weights,
            entry.watch.clone(),
            new_gens,
            new_state,
            watch_setup,
        ))
    }

    fn perform_auto_rollback(
        &self,
        service: &str,
        watch: &ActiveWatch,
        reason: String,
    ) -> Result<(), VaelwayError> {
        let now = OffsetDateTime::now_utc();
        let (prev_weights, restored_weights, new_gens) = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.services.get(service) else {
                return Ok(());
            };
            let mut restored_weights = BTreeMap::new();
            for slot_name in entry.slots.keys() {
                restored_weights.insert(
                    slot_name.clone(),
                    watch.previous_weights.get(slot_name).copied().unwrap_or(0),
                );
            }
            let new_gens =
                bump_changed_generations(&entry.generations, &entry.weights, &restored_weights);
            (entry.weights.clone(), restored_weights, new_gens)
        };

        let mut candidate = self.entry_clone(service)?;
        candidate.weights = restored_weights.clone();
        candidate.generations = new_gens.clone();
        candidate.watch = None;
        candidate.state = DeploymentState::RolledBack;
        let revision = self.ledger.append_revision(
            NewRevision {
                deployment_snapshot: Some(self.snapshot_with_entry(service, &candidate)?),
                kind: RevisionKind::AutoRollback,
                actor: "auto_rollback".to_owned(),
                reason: reason.clone(),
                service: Some(service.to_owned()),
                previous_weights: Some(prev_weights),
                new_weights: Some(restored_weights.clone()),
                config: None,
            },
            Some((DeploymentState::RolledBack, new_gens.clone())),
        )?;
        self.recorder
            .remove_window(service, &watch.target_slot, watch.generation);

        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.services.get_mut(service) {
                entry.weights = restored_weights.clone();
                entry.generations = new_gens;
                entry.watch = None;
                entry.state = DeploymentState::RolledBack;
                entry.last_revision_id = Some(revision.revision_id.clone());
                entry.updated_at = now;
            }
        }

        record_weight_metrics(service, &restored_weights);
        metrics::counter!(
            "vaelway_deploy_rollbacks_total",
            "service" => service.to_owned(),
            "reason" => "auto"
        )
        .increment(1);

        warn!(
            service = %service,
            slot = %watch.target_slot,
            revision_id = %revision.revision_id,
            %reason,
            "auto-rollback triggered"
        );

        self.emit_event(DeploymentEvent::AutoRolledBack {
            service: service.to_owned(),
            failed_slot: Some(watch.target_slot.clone()),
            restored_weights,
            revision_id: revision.revision_id,
            reason,
        });

        Ok(())
    }

    fn settle_watch_window(&self, service: &str, watch: &ActiveWatch) -> Result<(), VaelwayError> {
        let now = OffsetDateTime::now_utc();
        let mut candidate = self.entry_clone(service)?;
        candidate.watch = None;
        candidate.state = DeploymentState::Stable;
        candidate.updated_at = now;
        let revision = self.ledger.append_revision(
            NewRevision {
                kind: RevisionKind::ServiceShift,
                actor: "watcher".to_owned(),
                reason: "watch window settled".to_owned(),
                service: Some(service.to_owned()),
                previous_weights: Some(candidate.weights.clone()),
                new_weights: Some(candidate.weights.clone()),
                config: None,
                deployment_snapshot: Some(self.snapshot_with_entry(service, &candidate)?),
            },
            Some((candidate.state, candidate.generations.clone())),
        )?;
        candidate.last_revision_id = Some(revision.revision_id);
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .services
            .insert(service.to_owned(), candidate);
        self.recorder
            .remove_window(service, &watch.target_slot, watch.generation);

        info!(
            service = %service,
            slot = %watch.target_slot,
            "watch window completed cleanly; deployment is stable"
        );

        self.emit_event(DeploymentEvent::WatchSettled {
            service: service.to_owned(),
            slot: Some(watch.target_slot.clone()),
        });

        Ok(())
    }

    fn emit_event(&self, event: DeploymentEvent) {
        if let Some(ref tx) = self.events_tx {
            let _ = tx.send(event);
        }
    }
}

type PreparedRollback = (
    BTreeMap<String, u8>,
    BTreeMap<String, u8>,
    Option<ActiveWatch>,
    BTreeMap<String, u64>,
);

type PreparedTransition = (
    BTreeMap<String, u8>,
    Option<ActiveWatch>,
    BTreeMap<String, u64>,
    DeploymentState,
    Option<ActiveWatch>,
);

fn bump_changed_generations(
    current_gens: &BTreeMap<String, u64>,
    prev_weights: &BTreeMap<String, u8>,
    next_weights: &BTreeMap<String, u8>,
) -> BTreeMap<String, u64> {
    let mut updated = current_gens.clone();
    for (slot_name, &new_w) in next_weights {
        let old_w = prev_weights.get(slot_name).copied().unwrap_or(0);
        if new_w != old_w {
            let g = updated.entry(slot_name.clone()).or_insert(0);
            *g = g.saturating_add(1);
        }
    }
    updated
}

fn validate_restored_weights(
    service: &str,
    entry: &ServiceDeploymentEntry,
    raw_target: &BTreeMap<String, u8>,
) -> Result<BTreeMap<String, u8>, VaelwayError> {
    let mut restored_weights = BTreeMap::new();
    for slot_name in entry.slots.keys() {
        let w = raw_target.get(slot_name).copied().unwrap_or(0);
        if w > 0
            && entry
                .slots
                .get(slot_name)
                .is_none_or(|s| s.upstreams.is_empty())
        {
            return Err(VaelwayError::Deploy(format!(
                "cannot restore weight {w} on slot '{slot_name}' of service '{service}' with no upstreams"
            )));
        }
        restored_weights.insert(slot_name.clone(), w);
    }

    let sum: u32 = restored_weights.values().map(|&w| u32::from(w)).sum();
    if sum > 100 {
        return Err(VaelwayError::Deploy(format!(
            "rollback weights for service '{service}' exceed 100 (got {sum})"
        )));
    }

    Ok(restored_weights)
}

struct TransitionParams<'a> {
    service: &'a str,
    kind: RevisionKind,
    actor: String,
    reason: String,
    target_weights: BTreeMap<String, u8>,
    watch_target: Option<String>,
    auto_rollback: Option<AutoRollbackConfig>,
    promoted_slot: Option<String>,
}

fn normalize_config_slots(
    svc: &vaelway_core::config::ServiceConfig,
) -> BTreeMap<String, SlotConfig> {
    if svc.slots.is_empty() {
        let mut slots = BTreeMap::new();
        slots.insert(
            "default".to_owned(),
            SlotConfig {
                weight: 100,
                upstreams: svc.upstreams.clone(),
            },
        );
        slots
    } else {
        svc.slots.clone()
    }
}

fn resolve_actor(override_actor: Option<&str>, fallback: &str) -> String {
    match override_actor.map(str::trim) {
        Some(a) if !a.is_empty() => a.to_owned(),
        _ => {
            let fb = fallback.trim();
            if fb.is_empty() {
                "operator".to_owned()
            } else {
                fb.to_owned()
            }
        }
    }
}

fn resolve_reason(override_reason: Option<&str>, default_fn: impl FnOnce() -> String) -> String {
    match override_reason.map(str::trim) {
        Some(r) if !r.is_empty() => r.to_owned(),
        _ => default_fn(),
    }
}

fn select_watch_target(
    prev_weights: &BTreeMap<String, u8>,
    new_weights: &BTreeMap<String, u8>,
) -> Option<String> {
    let best_gain = new_weights
        .iter()
        .filter_map(|(slot, &new_w)| {
            let old_w = prev_weights.get(slot).copied().unwrap_or(0);
            let delta = new_w.saturating_sub(old_w);
            (delta > 0).then_some((delta, new_w, slot.clone()))
        })
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    if let Some((_, _, slot)) = best_gain {
        return Some(slot);
    }

    new_weights
        .iter()
        .max_by_key(|&(_, &w)| w)
        .map(|(slot, _)| slot.clone())
}

fn validate_auto_rollback_config(cfg: &AutoRollbackConfig) -> Result<(), VaelwayError> {
    if !cfg.error_rate_threshold.is_finite()
        || cfg.error_rate_threshold <= 0.0
        || cfg.error_rate_threshold > 1.0
    {
        return Err(VaelwayError::Deploy(
            "auto_rollback.error_rate_threshold must be finite and in (0.0, 1.0]".to_owned(),
        ));
    }
    if cfg.enabled {
        if cfg.eval_interval.as_duration().is_zero() {
            return Err(VaelwayError::Deploy(
                "auto_rollback.eval_interval must be > 0 when enabled".to_owned(),
            ));
        }
        if cfg.watch_window.as_duration() < cfg.eval_interval.as_duration() {
            return Err(VaelwayError::Deploy(
                "auto_rollback.watch_window must be >= eval_interval".to_owned(),
            ));
        }
    }
    Ok(())
}

async fn run_health_gate(
    health_checker: &dyn SlotHealthChecker,
    service: &str,
    slot: &str,
) -> Result<(), VaelwayError> {
    let SlotHealthSummary {
        total_upstreams,
        healthy_upstreams,
        open_circuit_breakers,
        healthy,
        ..
    } = health_checker.check_slot_health(service, slot).await;

    if !healthy || healthy_upstreams == 0 || open_circuit_breakers > 0 {
        return Err(VaelwayError::HealthGate(format!(
            "slot '{slot}' in service '{service}' failed pre-promotion health gate \
             (healthy={healthy}, healthy_upstreams={healthy_upstreams}/{total_upstreams}, \
             open_circuit_breakers={open_circuit_breakers})"
        )));
    }

    Ok(())
}

fn record_weight_metrics(service: &str, weights: &BTreeMap<String, u8>) {
    for (slot, &weight) in weights {
        metrics::gauge!(
            "vaelway_deploy_slot_weight",
            "service" => service.to_owned(),
            "slot" => slot.clone()
        )
        .set(f64::from(weight));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn config_revision_waits_for_durable_transition_to_be_published() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Arc::new(DeploymentManager::open(dir.path()).unwrap());
        let mut config = VaelwayConfig::default();
        config.services.insert(
            "api".into(),
            vaelway_core::config::ServiceConfig {
                slots: [("blue", 50), ("green", 50)]
                    .into_iter()
                    .map(|(slot, weight)| {
                        (
                            slot.to_owned(),
                            SlotConfig {
                                weight,
                                upstreams: Vec::new(),
                            },
                        )
                    })
                    .collect(),
                ..Default::default()
            },
        );
        manager.sync_from_config(&config);
        let expected = BTreeMap::from([("blue".into(), 100), ("green".into(), 0)]);

        // Pause a transition at the exact former race window: its restored snapshot
        // is durable, but readers still see the old canary until publication.
        let commit = manager.commit_lock.lock().unwrap();
        let mut candidate = manager.entry_clone("api").unwrap();
        candidate.weights = expected.clone();
        candidate.state = DeploymentState::RolledBack;
        manager
            .ledger
            .append_revision(
                NewRevision {
                    deployment_snapshot: Some(
                        manager.snapshot_with_entry("api", &candidate).unwrap(),
                    ),
                    kind: RevisionKind::AutoRollback,
                    actor: "test".into(),
                    reason: "paused rollback".into(),
                    service: Some("api".into()),
                    previous_weights: Some(manager.authoritative_weights()["api"].clone()),
                    new_weights: Some(expected.clone()),
                    config: None,
                },
                Some((candidate.state, candidate.generations.clone())),
            )
            .unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let writer = {
            let manager = manager.clone();
            std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                let revision = manager
                    .record_config_revision(RevisionKind::ConfigReload, "test", "reload", &config)
                    .unwrap();
                done_tx.send(revision).unwrap();
            })
        };
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        manager
            .state
            .write()
            .unwrap()
            .services
            .insert("api".into(), candidate);
        drop(commit);
        let revision = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        writer.join().unwrap();
        assert_eq!(
            revision.deployment_snapshot.unwrap()["services"]["api"]["weights"],
            serde_json::to_value(&expected).unwrap()
        );
        assert_eq!(
            DeploymentManager::open(dir.path())
                .unwrap()
                .authoritative_weights()["api"],
            expected
        );
        // A missing checkpoint must replay the same authoritative JSONL snapshots.
        std::fs::remove_file(dir.path().join("ledger/state.json")).unwrap();
        assert_eq!(
            DeploymentManager::open(dir.path())
                .unwrap()
                .authoritative_weights()["api"],
            expected
        );
    }

    struct UnusedHealth;
    #[async_trait::async_trait]
    impl SlotHealthChecker for UnusedHealth {
        async fn check_slot_health(&self, _: &str, _: &str) -> SlotHealthSummary {
            panic!("forced promotion must not invoke health checker");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // Exercise both failed commit paths and their retries with the same fixture.
    async fn failed_auto_rollback_or_settlement_preserves_watch_and_breach_counters_for_retry() {
        for breach in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let manager = DeploymentManager::open(dir.path()).unwrap();
            let mut config = VaelwayConfig::default();
            config.services.insert(
                "api".into(),
                vaelway_core::config::ServiceConfig {
                    slots: [("blue", 100), ("green", 0)]
                        .into_iter()
                        .map(|(slot, weight)| {
                            (
                                slot.to_owned(),
                                SlotConfig {
                                    weight,
                                    upstreams: vec![UpstreamConfig {
                                        address: "127.0.0.1:9001".into(),
                                        ..Default::default()
                                    }],
                                },
                            )
                        })
                        .collect(),
                    ..Default::default()
                },
            );
            manager.sync_from_config(&config);
            manager
                .promote_slot(
                    "api",
                    PromoteSlotRequest {
                        slot: "green".into(),
                        force: true,
                        actor: None,
                        reason: None,
                        auto_rollback: Some(AutoRollbackConfig {
                            enabled: true,
                            consecutive_failures: 1,
                            min_requests: 100,
                            ..Default::default()
                        }),
                    },
                    "test",
                    &UnusedHealth,
                )
                .await
                .unwrap();
            let generation = manager.slot_generations()["api"]["green"];
            if breach {
                manager
                    .recorder
                    .record_5xx_or_failure("api", "green", generation);
            }
            {
                let mut state = manager.state.write().unwrap();
                let watch = state
                    .services
                    .get_mut("api")
                    .unwrap()
                    .watch
                    .as_mut()
                    .unwrap();
                watch.next_eval_at = OffsetDateTime::UNIX_EPOCH;
                if !breach {
                    watch.watch_until = OffsetDateTime::UNIX_EPOCH;
                }
            }
            let before = serde_json::to_value(manager.list_deployments()).unwrap();
            let ledger = dir.path().join("ledger/deployments.jsonl");
            let saved = ledger.with_extension("saved");
            std::fs::rename(&ledger, &saved).unwrap();
            std::fs::create_dir(&ledger).unwrap();
            manager.evaluate_watches().await;
            assert_eq!(
                serde_json::to_value(manager.list_deployments()).unwrap(),
                before
            );
            if breach {
                assert_eq!(
                    manager
                        .recorder
                        .snapshot_counts("api", "green", generation)
                        .unwrap()
                        .consecutive_failures,
                    1
                );
            }
            std::fs::remove_dir(&ledger).unwrap();
            std::fs::rename(saved, ledger).unwrap();
            manager.evaluate_watches().await;
            assert_eq!(
                manager.get_deployment("api").unwrap().state,
                if breach {
                    DeploymentState::RolledBack
                } else {
                    DeploymentState::Stable
                }
            );
            assert!(
                manager
                    .recorder
                    .snapshot_counts("api", "green", generation)
                    .is_none()
            );
        }
    }
}
