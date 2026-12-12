//! Persistent append-only deployment and configuration revision ledger.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use vaelway_core::config::{UpstreamConfig, VaelwayConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{DeploymentState, RevisionKind, RevisionRecord};

const LEDGER_DIR_NAME: &str = "ledger";
const DEPLOYMENTS_FILE_NAME: &str = "deployments.jsonl";
const STATE_FILE_NAME: &str = "state.json";
const STATE_SCHEMA_VERSION: u32 = 1;

/// On-disk checkpoint of authoritative deployment state for fast restart recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct LedgerStateCheckpoint {
    version: u32,
    next_seq: u64,
    latest_revision_id: Option<String>,
    weights: BTreeMap<String, BTreeMap<String, u8>>,
    generations: BTreeMap<String, BTreeMap<String, u64>>,
    states: BTreeMap<String, DeploymentState>,
    last_service_revisions: BTreeMap<String, String>,
    staged_upstreams: BTreeMap<String, BTreeMap<String, Vec<UpstreamConfig>>>,
    deployment_snapshot: Option<serde_json::Value>,
}

impl Default for LedgerStateCheckpoint {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            next_seq: 1,
            latest_revision_id: None,
            weights: BTreeMap::new(),
            generations: BTreeMap::new(),
            states: BTreeMap::new(),
            last_service_revisions: BTreeMap::new(),
            staged_upstreams: BTreeMap::new(),
            deployment_snapshot: None,
        }
    }
}

/// Snapshot of recovered state loaded from disk on startup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveredLedgerState {
    /// Full replayable manager state, including watch baselines.
    pub deployment_snapshot: Option<serde_json::Value>,
    /// Authoritative API-staged endpoints.
    pub staged_upstreams: BTreeMap<String, BTreeMap<String, Vec<UpstreamConfig>>>,
    /// Authoritative slot weights per service.
    pub weights: BTreeMap<String, BTreeMap<String, u8>>,
    /// Per-service, per-slot generation counters.
    pub generations: BTreeMap<String, BTreeMap<String, u64>>,
    /// Per-service deployment lifecycle state.
    pub states: BTreeMap<String, DeploymentState>,
    /// Most recent revision ID per service.
    pub last_service_revisions: BTreeMap<String, String>,
}

/// Parameters for appending a new immutable revision to [`DeploymentLedger`].
#[derive(Clone, Debug)]
pub struct NewRevision {
    /// Complete proposed deployment state for authoritative replay.
    pub deployment_snapshot: Option<serde_json::Value>,
    /// Revision event classification.
    pub kind: RevisionKind,
    /// Operator or subsystem initiating the change.
    pub actor: String,
    /// Human-readable reason for the revision.
    pub reason: String,
    /// Target service name for service-scoped transitions.
    pub service: Option<String>,
    /// Slot weights before the transition.
    pub previous_weights: Option<BTreeMap<String, u8>>,
    /// Slot weights after the transition.
    pub new_weights: Option<BTreeMap<String, u8>>,
    /// Optional full configuration to snapshot (masked in [`RevisionRecord`]).
    pub config: Option<VaelwayConfig>,
}

#[derive(Debug)]
struct LedgerInner {
    next_seq: u64,
    revisions: Vec<RevisionRecord>,
    revision_index: HashMap<String, usize>,
    configs: HashMap<String, VaelwayConfig>,
    checkpoint: LedgerStateCheckpoint,
}

/// Persistent or in-memory immutable revision ledger backed by
/// `<state_dir>/ledger/deployments.jsonl` and `<state_dir>/ledger/state.json`.
#[derive(Debug)]
pub struct DeploymentLedger {
    ledger_dir: Option<PathBuf>,
    inner: RwLock<LedgerInner>,
}

impl DeploymentLedger {
    /// Creates an ephemeral in-memory [`DeploymentLedger`] suitable for unit tests.
    pub fn in_memory() -> Self {
        Self {
            ledger_dir: None,
            inner: RwLock::new(LedgerInner {
                next_seq: 1,
                revisions: Vec::new(),
                revision_index: HashMap::new(),
                configs: HashMap::new(),
                checkpoint: LedgerStateCheckpoint::default(),
            }),
        }
    }

    /// Opens or initializes a disk-backed [`DeploymentLedger`] under `<state_dir>/ledger/`.
    ///
    /// Loads existing `deployments.jsonl` revision history and `state.json` checkpoint,
    /// replaying any trailing JSONL revisions written after the last checkpoint.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, VaelwayError> {
        let ledger_dir = state_dir.as_ref().join(LEDGER_DIR_NAME);
        fs::create_dir_all(&ledger_dir)?;

        let jsonl_path = ledger_dir.join(DEPLOYMENTS_FILE_NAME);
        let state_path = ledger_dir.join(STATE_FILE_NAME);

        let revisions = read_jsonl_revisions(&jsonl_path)?;
        let mut revision_index = HashMap::with_capacity(revisions.len());
        let mut max_seq: u64 = 0;

        for (idx, rev) in revisions.iter().enumerate() {
            if rev.deployment_snapshot.is_some() {
                apply_deployment_snapshot(&mut LedgerStateCheckpoint::default(), rev)?;
            }
            if revision_index
                .insert(rev.revision_id.clone(), idx)
                .is_some()
                || parse_revision_seq(&rev.revision_id).is_none_or(|seq| seq <= max_seq)
            {
                return Err(VaelwayError::Deploy(
                    "invalid ledger revision sequence".to_owned(),
                ));
            }
            if let Some(seq) = parse_revision_seq(&rev.revision_id) {
                max_seq = max_seq.max(seq);
            }
        }

        let mut checkpoint = if state_path.exists() {
            let bytes = fs::read(&state_path)?;
            let mut parsed: LedgerStateCheckpoint =
                serde_json::from_slice(&bytes).map_err(|err| {
                    VaelwayError::Deploy(format!(
                        "failed to parse ledger checkpoint {}: {err}",
                        state_path.display()
                    ))
                })?;
            reconcile_trailing_revisions(&mut parsed, &revisions)?;
            parsed
        } else {
            let mut rebuilt = LedgerStateCheckpoint::default();
            reconcile_trailing_revisions(&mut rebuilt, &revisions)?;
            rebuilt
        };

        let next_seq = checkpoint.next_seq.max(max_seq.saturating_add(1)).max(1);
        checkpoint.next_seq = next_seq;

        Ok(Self {
            ledger_dir: Some(ledger_dir),
            inner: RwLock::new(LedgerInner {
                next_seq,
                revisions,
                revision_index,
                configs: HashMap::new(),
                checkpoint,
            }),
        })
    }

    /// Returns recovered service weights, generations, and states loaded at startup.
    pub fn recovered_state(&self) -> RecoveredLedgerState {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        RecoveredLedgerState {
            deployment_snapshot: guard.checkpoint.deployment_snapshot.clone(),
            staged_upstreams: guard.checkpoint.staged_upstreams.clone(),
            weights: guard.checkpoint.weights.clone(),
            generations: guard.checkpoint.generations.clone(),
            states: guard.checkpoint.states.clone(),
            last_service_revisions: guard.checkpoint.last_service_revisions.clone(),
        }
    }

    /// Appends a new immutable revision record and persists checkpoint state when disk-backed.
    ///
    /// When `new_revision.service` is `Some`, updates that service's persisted weights,
    /// generation counters, and [`DeploymentState`] atomically in `state.json`.
    pub fn append_revision(
        &self,
        new_revision: NewRevision,
        service_state: Option<(DeploymentState, BTreeMap<String, u64>)>,
    ) -> Result<RevisionRecord, VaelwayError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);

        let seq = guard.next_seq;
        let revision_id = format_revision_id(seq);
        let config_snapshot = new_revision
            .config
            .as_ref()
            .map(VaelwayConfig::redacted_json);

        let record = RevisionRecord {
            deployment_snapshot: new_revision.deployment_snapshot,
            revision_id: revision_id.clone(),
            timestamp: OffsetDateTime::now_utc(),
            kind: new_revision.kind,
            actor: new_revision.actor,
            reason: new_revision.reason,
            service: new_revision.service.clone(),
            previous_weights: new_revision.previous_weights,
            new_weights: new_revision.new_weights.clone(),
            config_snapshot,
        };

        let mut next_checkpoint = guard.checkpoint.clone();
        next_checkpoint.next_seq = seq.saturating_add(1);
        next_checkpoint.latest_revision_id = Some(revision_id.clone());

        if let Some(svc_name) = &new_revision.service {
            next_checkpoint
                .last_service_revisions
                .insert(svc_name.clone(), revision_id.clone());
            if let Some(weights) = &new_revision.new_weights {
                next_checkpoint
                    .weights
                    .insert(svc_name.clone(), weights.clone());
            }
            if let Some((state, gens)) = service_state {
                next_checkpoint.states.insert(svc_name.clone(), state);
                next_checkpoint.generations.insert(svc_name.clone(), gens);
            }
        }
        apply_deployment_snapshot(&mut next_checkpoint, &record)?;

        if let Some(dir) = &self.ledger_dir {
            append_jsonl_record(&dir.join(DEPLOYMENTS_FILE_NAME), &record)?;
            if let Err(error) =
                write_checkpoint_atomic(&dir.join(STATE_FILE_NAME), &next_checkpoint)
            {
                tracing::warn!(%error, "revision committed; checkpoint failed and will be recovered by replay");
            }
        }

        if let Some(cfg) = new_revision.config {
            guard.configs.insert(revision_id.clone(), cfg);
        }

        let idx = guard.revisions.len();
        guard.revisions.push(record.clone());
        guard.revision_index.insert(revision_id, idx);
        guard.next_seq = next_checkpoint.next_seq;
        guard.checkpoint = next_checkpoint;

        Ok(record)
    }

    /// Updates the persisted checkpoint (`state.json`) without appending a new JSONL revision
    /// (e.g., when a watch window settles to [`DeploymentState::Stable`] or config sync seeds defaults).
    pub fn persist_checkpoint(
        &self,
        weights: BTreeMap<String, BTreeMap<String, u8>>,
        generations: BTreeMap<String, BTreeMap<String, u64>>,
        states: BTreeMap<String, DeploymentState>,
    ) -> Result<(), VaelwayError> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut next_checkpoint = guard.checkpoint.clone();
        next_checkpoint.weights = weights;
        next_checkpoint.generations = generations;
        next_checkpoint.states = states;

        if let Some(dir) = &self.ledger_dir {
            write_checkpoint_atomic(&dir.join(STATE_FILE_NAME), &next_checkpoint)?;
        }

        guard.checkpoint = next_checkpoint;
        Ok(())
    }

    /// Lists revisions in reverse chronological order (newest first), optionally filtered by
    /// `service_filter` and truncated to `limit`.
    pub fn list_revisions(
        &self,
        limit: Option<usize>,
        service_filter: Option<&str>,
    ) -> Vec<RevisionRecord> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let iter = guard
            .revisions
            .iter()
            .rev()
            .filter(|rev| match service_filter {
                Some(svc) => rev.service.as_deref() == Some(svc),
                None => true,
            });

        match limit {
            Some(max) => iter.take(max).cloned().collect(),
            None => iter.cloned().collect(),
        }
    }

    /// Retrieves a single [`RevisionRecord`] by `revision_id`.
    pub fn get_revision(&self, revision_id: &str) -> Option<RevisionRecord> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .revision_index
            .get(revision_id)
            .and_then(|&idx| guard.revisions.get(idx))
            .cloned()
    }

    /// Returns the most recently recorded revision ID, if any revisions exist.
    pub fn latest_revision_id(&self) -> Option<String> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.revisions.last().map(|r| r.revision_id.clone())
    }

    /// Returns the total number of recorded revisions.
    pub fn len(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.revisions.len()
    }

    /// Returns `true` if no revisions have been recorded yet.
    pub fn is_empty(&self) -> bool {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.revisions.is_empty()
    }

    /// Retrieves the [`VaelwayConfig`] associated with `revision_id` for whole-config rollback.
    ///
    /// Returns the full unredacted config when recorded in the current process, or falls back
    /// to deserializing the persisted `config_snapshot` after a process restart.
    pub fn get_config_for_rollback(
        &self,
        revision_id: &str,
    ) -> Result<VaelwayConfig, VaelwayError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(cfg) = guard.configs.get(revision_id) {
            return Ok(cfg.clone());
        }

        let Some(&idx) = guard.revision_index.get(revision_id) else {
            return Err(VaelwayError::NotFound(format!(
                "revision '{revision_id}' not found"
            )));
        };

        let rev = &guard.revisions[idx];
        let Some(snapshot) = &rev.config_snapshot else {
            return Err(VaelwayError::Deploy(format!(
                "revision '{revision_id}' does not contain a configuration snapshot"
            )));
        };

        serde_json::from_value(snapshot.clone()).map_err(|err| {
            VaelwayError::Deploy(format!(
                "failed to deserialize config snapshot for revision '{revision_id}': {err}"
            ))
        })
    }

    /// Finds the most recent `previous_weights` recorded for `service` whose weights differ from
    /// `current_weights`, used as a fallback target for manual rollback.
    pub(crate) fn find_previous_weights_for_service(
        &self,
        service: &str,
        current_weights: &BTreeMap<String, u8>,
    ) -> Option<BTreeMap<String, u8>> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        for rev in guard.revisions.iter().rev() {
            if rev.service.as_deref() != Some(service) {
                continue;
            }
            if let Some(prev) = &rev.previous_weights
                && prev != current_weights
            {
                return Some(prev.clone());
            }
        }
        None
    }
}

fn format_revision_id(seq: u64) -> String {
    format!("rev-{seq:04}")
}

fn parse_revision_seq(revision_id: &str) -> Option<u64> {
    revision_id.strip_prefix("rev-")?.parse::<u64>().ok()
}

fn read_jsonl_revisions(path: &Path) -> Result<Vec<RevisionRecord>, VaelwayError> {
    if !path.exists() {
        return Ok(Vec::new());
    }

    let bytes = fs::read(path)?;
    let mut revisions = Vec::new();
    let mut offset = 0;
    for (line_idx, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        if !line.ends_with(b"\n") {
            tracing::warn!(path = %path.display(), "recovering torn trailing deployment ledger line");
            let file = OpenOptions::new().write(true).open(path)?;
            file.set_len(offset)?;
            file.sync_all()?;
            break;
        }
        let rec: RevisionRecord = serde_json::from_slice(line).map_err(|err| {
            VaelwayError::Deploy(format!(
                "corrupt ledger entry at {}:{}: {err}",
                path.display(),
                line_idx + 1
            ))
        })?;
        revisions.push(rec);
        offset += line.len() as u64;
    }

    Ok(revisions)
}

fn reconcile_trailing_revisions(
    checkpoint: &mut LedgerStateCheckpoint,
    revisions: &[RevisionRecord],
) -> Result<(), VaelwayError> {
    let start_idx = match &checkpoint.latest_revision_id {
        Some(latest_id) => revisions
            .iter()
            .position(|r| &r.revision_id == latest_id)
            .map_or(0, |pos| pos + 1),
        None => 0,
    };

    for rev in &revisions[start_idx..] {
        if let Some(seq) = parse_revision_seq(&rev.revision_id) {
            checkpoint.next_seq = checkpoint.next_seq.max(seq.saturating_add(1));
        }
        checkpoint.latest_revision_id = Some(rev.revision_id.clone());
        apply_deployment_snapshot(checkpoint, rev)?;

        if let Some(svc) = &rev.service {
            checkpoint
                .last_service_revisions
                .insert(svc.clone(), rev.revision_id.clone());
            if rev.deployment_snapshot.is_some() {
                continue;
            }
            if let Some(new_w) = &rev.new_weights {
                checkpoint.weights.insert(svc.clone(), new_w.clone());
            }
            let inferred_state = match rev.kind {
                RevisionKind::ServiceStage => DeploymentState::Staged,
                RevisionKind::ServiceShift | RevisionKind::ServicePromote => {
                    DeploymentState::Stable
                }
                RevisionKind::ServiceRollback | RevisionKind::AutoRollback => {
                    DeploymentState::RolledBack
                }
                _ => DeploymentState::Unconfigured,
            };
            checkpoint.states.insert(svc.clone(), inferred_state);
        }
    }
    Ok(())
}

fn apply_deployment_snapshot(
    checkpoint: &mut LedgerStateCheckpoint,
    record: &RevisionRecord,
) -> Result<(), VaelwayError> {
    #[derive(Deserialize)]
    struct Service {
        weights: BTreeMap<String, u8>,
        generations: BTreeMap<String, u64>,
        state: DeploymentState,
        staged_upstreams: BTreeMap<String, Vec<UpstreamConfig>>,
    }
    #[derive(Deserialize)]
    struct Snapshot {
        services: BTreeMap<String, Service>,
    }
    let Some(snapshot) = &record.deployment_snapshot else {
        return Ok(());
    };
    let parsed: Snapshot = serde_json::from_value(snapshot.clone())
        .map_err(|err| VaelwayError::Deploy(format!("invalid deployment snapshot: {err}")))?;
    checkpoint.weights.clear();
    checkpoint.generations.clear();
    checkpoint.states.clear();
    checkpoint.staged_upstreams.clear();
    for (name, entry) in parsed.services {
        checkpoint.weights.insert(name.clone(), entry.weights);
        checkpoint
            .generations
            .insert(name.clone(), entry.generations);
        checkpoint.states.insert(name.clone(), entry.state);
        checkpoint
            .staged_upstreams
            .insert(name, entry.staged_upstreams);
    }
    checkpoint.deployment_snapshot = Some(snapshot.clone());
    Ok(())
}

fn append_jsonl_record(path: &Path, record: &RevisionRecord) -> Result<(), VaelwayError> {
    let mut line = serde_json::to_vec(record).map_err(|err| {
        VaelwayError::Deploy(format!("failed to serialize revision record: {err}"))
    })?;
    line.push(b'\n');

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let previous_len = file.metadata()?.len();
    // Persist a newly created directory entry before appending. After the synced
    // record there must be no fallible work that reports a committed event as rejected.
    File::open(path.parent().unwrap_or_else(|| Path::new(".")))?.sync_all()?;
    if let Err(error) = file.write_all(&line).and_then(|()| file.sync_all()) {
        file.set_len(previous_len)?;
        file.sync_all()?;
        return Err(error.into());
    }
    Ok(())
}

fn write_checkpoint_atomic(
    path: &Path,
    checkpoint: &LedgerStateCheckpoint,
) -> Result<(), VaelwayError> {
    let parent = path.parent().ok_or_else(|| {
        VaelwayError::Deploy(format!("invalid ledger state path: {}", path.display()))
    })?;
    let tmp_name = format!(".state.json.tmp.{}", Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let payload = serde_json::to_vec_pretty(checkpoint).map_err(|err| {
        VaelwayError::Deploy(format!("failed to serialize ledger checkpoint: {err}"))
    })?;

    let write_res = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&tmp_path)?;
        file.write_all(&payload)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaelwayError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaelwayError::Io(err));
    }
    File::open(parent)?.sync_all()?;

    Ok(())
}
