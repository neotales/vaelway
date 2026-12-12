//! Tamper-evident SHA-256 hash-chained audit pipeline and JSONL file sink.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use vaelx_audit::{
    AuditPipeline, GENESIS_CHAIN_HASH, HashChainEnricher, META_CHAIN_HASH, verify_hash_chain,
};
use vaelx_audit_core::{
    AuditBatchSink, AuditError, AuditOutcome, AuditPage, AuditQuery, AuditQueryStore, AuditRecord,
    AuditSink, MemoryAuditSink, PrivacyPolicy, SinkCapabilities, SinkKind,
};

use crate::error::ObservabilityError;
use crate::otel::TraceContext;

/// Default maximum number of recent audit records retained in the in-memory query ring buffer.
const DEFAULT_RING_BUFFER_CAPACITY: usize = 10_000;

/// Paginated audit query response including cryptographic hash-chain integrity status.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditQueryResponse {
    /// Total number of matching records in the queryable store.
    pub total: u64,
    /// `true` when the persisted JSONL hash chain verifies cleanly from genesis.
    pub chain_valid: bool,
    /// Matching audit records ordered newest-first.
    pub records: Vec<AuditRecord>,
}

/// Append-only JSONL file audit sink backed by a bounded in-memory ring buffer for queries.
#[derive(Debug)]
pub struct JsonlFileAuditSink {
    path: PathBuf,
    writer: Mutex<File>,
    expected_len: AtomicU64,
    ring: RwLock<VecDeque<AuditRecord>>,
    max_records: usize,
}

impl JsonlFileAuditSink {
    /// Opens or creates a JSONL audit log at `path` with the default ring buffer capacity (`10_000`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ObservabilityError> {
        Self::open_with_capacity(path, DEFAULT_RING_BUFFER_CAPACITY)
    }

    /// Opens or creates a JSONL audit log at `path`, loading existing records into a ring buffer
    /// capped at `max_records`.
    pub fn open_with_capacity(
        path: impl AsRef<Path>,
        max_records: usize,
    ) -> Result<Self, ObservabilityError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let max_records = max_records.max(1);
        let mut ring = VecDeque::new();
        if path.exists() {
            let file = File::open(&path)?;
            let reader = BufReader::new(file);
            for line_res in reader.lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(record) = serde_json::from_str::<AuditRecord>(trimmed) {
                    if ring.len() == max_records {
                        ring.pop_front();
                    }
                    ring.push_back(record);
                }
            }
        }

        let newly_created = !path.exists() && !path.with_extension("head").exists();
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        options.mode(0o600);
        let writer = options.open(&path)?;
        #[cfg(unix)]
        writer.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        if newly_created {
            write_head(&path.with_extension("head"), GENESIS_CHAIN_HASH)?;
        }
        let expected_len = AtomicU64::new(writer.metadata()?.len());

        Ok(Self {
            path,
            writer: Mutex::new(writer),
            expected_len,
            ring: RwLock::new(ring),
            max_records,
        })
    }

    /// Returns the filesystem path of the JSONL audit log.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the most recent `chain_hash` stored in the loaded ring buffer, if any.
    pub fn last_chain_hash(&self) -> Option<String> {
        let guard = self
            .ring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.back().and_then(|rec| {
            rec.metadata
                .get(META_CHAIN_HASH)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
    }

    /// Flushes buffered OS writes for the underlying JSONL file.
    pub fn flush_file(&self) -> Result<(), ObservabilityError> {
        let mut guard = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.flush()?;
        Ok(())
    }

    /// Reads all JSONL records from disk and verifies the SHA-256 hash chain from genesis.
    ///
    /// Returns `Ok(false)` if any line is malformed JSON or if any hash-chain link fails
    /// verification.
    pub fn verify_chain(&self) -> Result<bool, ObservabilityError> {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.path.exists() {
            return Ok(false);
        }
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let mut records = Vec::new();
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(record) = serde_json::from_str::<AuditRecord>(trimmed) else {
                return Ok(false);
            };
            records.push(record);
        }
        let Ok(head) = std::fs::read_to_string(self.path.with_extension("head")) else {
            return Ok(false);
        };
        let final_hash = records
            .last()
            .and_then(|record| record.metadata.get(META_CHAIN_HASH))
            .and_then(Value::as_str)
            .unwrap_or(GENESIS_CHAIN_HASH);
        Ok(verify_hash_chain(&records, GENESIS_CHAIN_HASH) && head == final_hash)
    }

    fn append_records(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
        for record in records {
            record.validate()?;
        }

        let mut encoded = String::new();
        for record in records {
            let line = serde_json::to_string(record)?;
            encoded.push_str(&line);
            encoded.push('\n');
        }

        let mut file = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected = self.expected_len.load(Ordering::Relaxed);
        if file
            .metadata()
            .map_err(|err| AuditError::sink("jsonl-file", err.to_string()))?
            .len()
            != expected
            || std::fs::metadata(&self.path)
                .map_err(|err| AuditError::sink("jsonl-file", err.to_string()))?
                .len()
                != expected
        {
            return Err(AuditError::sink(
                "jsonl-file",
                "audit length changed outside append; refusing to overwrite anchor",
            ));
        }
        file.write_all(encoded.as_bytes())
            .map_err(|err| AuditError::sink("jsonl-file", err.to_string()))?;
        file.flush()
            .map_err(|err| AuditError::sink("jsonl-file", err.to_string()))?;
        file.sync_all()
            .map_err(|err| AuditError::sink("jsonl-file", err.to_string()))?;
        if let Some(record) = records.last() {
            let hash = record
                .metadata
                .get(META_CHAIN_HASH)
                .and_then(Value::as_str)
                .ok_or_else(|| AuditError::sink("jsonl-file", "missing chain hash"))?;
            write_head(&self.path.with_extension("head"), hash)
                .map_err(|err| AuditError::sink("jsonl-file", err.to_string()))?;
        }
        self.expected_len
            .store(expected + encoded.len() as u64, Ordering::Relaxed);

        let mut ring = self
            .ring
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for record in records {
            if ring.len() == self.max_records {
                ring.pop_front();
            }
            ring.push_back(record.clone());
        }

        Ok(())
    }
}

#[async_trait]
impl AuditSink for JsonlFileAuditSink {
    fn name(&self) -> &'static str {
        "jsonl-file"
    }

    fn capabilities(&self) -> SinkCapabilities {
        SinkCapabilities {
            kind: SinkKind::Worm,
            supports_batch: true,
            supports_query: true,
            immutable_worm: false,
        }
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        self.append_records(std::slice::from_ref(record))
    }
}

fn write_head(path: &Path, hash: &str) -> std::io::Result<()> {
    let temporary = path.with_extension(format!("head.tmp-{}", Uuid::new_v4()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(hash.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
        )?
        .sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[async_trait]
impl AuditBatchSink for JsonlFileAuditSink {
    async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
        self.append_records(records)
    }
}

#[async_trait]
impl AuditQueryStore for JsonlFileAuditSink {
    async fn query(&self, query: &AuditQuery) -> Result<AuditPage, AuditError> {
        query.validate()?;
        let guard = self
            .ring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut matched: Vec<AuditRecord> = guard
            .iter()
            .filter(|rec| matches_query(rec, query))
            .cloned()
            .collect();
        matched.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
        let total = u64::try_from(matched.len()).unwrap_or(u64::MAX);
        let limit = query.effective_limit();
        let offset_usize = usize::try_from(query.offset).unwrap_or(usize::MAX);
        let items = matched
            .into_iter()
            .skip(offset_usize)
            .take(limit as usize)
            .collect();
        Ok(AuditPage {
            items,
            total,
            limit,
            offset: query.offset,
        })
    }

    async fn get_by_id(&self, id: Uuid) -> Result<Option<AuditRecord>, AuditError> {
        let guard = self
            .ring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.iter().find(|rec| rec.id == id).cloned())
    }
}

#[derive(Debug)]
enum AuditBackend {
    Jsonl(Arc<JsonlFileAuditSink>),
    Memory(Arc<MemoryAuditSink>),
}

/// High-level tamper-evident audit logger wrapping `vaelx_audit::AuditPipeline` +
/// `HashChainEnricher` + [`JsonlFileAuditSink`] (or in-memory fallback when no file path is set).
#[derive(Debug)]
pub struct VaelwayAuditLog {
    pipeline: AuditPipeline,
    backend: AuditBackend,
    mutation: tokio::sync::Mutex<()>,
}

impl VaelwayAuditLog {
    /// Opens a persistent hash-chained JSONL audit log at `path`.
    pub fn open(
        path: impl AsRef<Path>,
        service_name: impl Into<String>,
    ) -> Result<Self, ObservabilityError> {
        Self::new(Some(path.as_ref()), service_name)
    }

    /// Creates a tamper-evident audit log backed by `audit_log_path` when `Some`, or an
    /// in-memory query store when `None`.
    pub fn new(
        audit_log_path: Option<&Path>,
        service_name: impl Into<String>,
    ) -> Result<Self, ObservabilityError> {
        let service_name = service_name.into();
        let (backend, sink): (AuditBackend, Arc<dyn AuditSink>) = if let Some(path) = audit_log_path
        {
            let jsonl = Arc::new(JsonlFileAuditSink::open(path)?);
            if !jsonl.verify_chain()? {
                return Err(AuditError::sink(
                    "jsonl-file",
                    "audit chain or head anchor does not verify; refusing to extend",
                )
                .into());
            }
            let as_sink: Arc<dyn AuditSink> = jsonl.clone();
            (AuditBackend::Jsonl(jsonl), as_sink)
        } else {
            let mem = Arc::new(MemoryAuditSink::new());
            let as_sink: Arc<dyn AuditSink> = mem.clone();
            (AuditBackend::Memory(mem), as_sink)
        };

        let enricher = match &backend {
            AuditBackend::Jsonl(jsonl) => match jsonl.last_chain_hash() {
                Some(seed) => Arc::new(HashChainEnricher::with_seed_hash(seed)),
                None => Arc::new(HashChainEnricher::new()),
            },
            AuditBackend::Memory(_) => Arc::new(HashChainEnricher::new()),
        };

        let pipeline = AuditPipeline::builder()
            .with_sync_sink(sink)
            .with_enricher(enricher)
            .with_service_name(service_name)
            .with_privacy(PrivacyPolicy::default())
            .build();

        Ok(Self {
            pipeline,
            backend,
            mutation: tokio::sync::Mutex::new(()),
        })
    }

    /// Records an audited control-plane or deployment mutation and returns its `UUIDv7` ID.
    pub async fn record_mutation(
        &self,
        action: impl Into<String>,
        actor: Option<&str>,
        ip: Option<&str>,
        trace_ctx: Option<&TraceContext>,
        outcome: AuditOutcome,
        metadata: Value,
    ) -> Result<Uuid, ObservabilityError> {
        let _mutation = self.mutation.lock().await;
        let mut record = AuditRecord::new(action).with_outcome(outcome);
        if let Some(actor_str) = actor {
            record = record.with_user_id(actor_str);
        }
        if let Some(ip_str) = ip {
            record = record.with_ip(ip_str);
        }
        if let Some(ctx) = trace_ctx {
            record = record.with_otel(ctx.to_otel_context());
        }
        if metadata.is_object() {
            record = record.with_metadata_object(metadata);
        } else if !metadata.is_null() {
            record = record.with_metadata("value", metadata);
        }

        let report = self.pipeline.emit(record).await?;
        Ok(report.record_id)
    }

    /// Queries recent audit records filtered by `name_prefix` and `limit`, returning hash-chain
    /// verification status alongside the records.
    pub async fn query(
        &self,
        limit: u32,
        name_prefix: Option<&str>,
    ) -> Result<AuditQueryResponse, ObservabilityError> {
        let mut q = AuditQuery::new().limit(limit);
        if let Some(prefix) = name_prefix {
            q = q.name_prefix(prefix);
        }
        self.query_with(&q).await
    }

    /// Executes a full [`AuditQuery`] and verifies hash-chain integrity.
    pub async fn query_with(
        &self,
        query: &AuditQuery,
    ) -> Result<AuditQueryResponse, ObservabilityError> {
        let (page, chain_valid) = match &self.backend {
            AuditBackend::Jsonl(jsonl) => {
                let page = jsonl.query(query).await?;
                let valid = jsonl.verify_chain()?;
                (page, valid)
            }
            AuditBackend::Memory(mem) => {
                let page = mem.query(query).await?;
                let snapshot = mem.snapshot();
                let valid = verify_hash_chain(&snapshot, GENESIS_CHAIN_HASH);
                (page, valid)
            }
        };

        Ok(AuditQueryResponse {
            total: page.total,
            chain_valid,
            records: page.items,
        })
    }

    /// Verifies the SHA-256 hash chain across all persisted records.
    pub fn verify_chain(&self) -> Result<bool, ObservabilityError> {
        match &self.backend {
            AuditBackend::Jsonl(jsonl) => jsonl.verify_chain(),
            AuditBackend::Memory(mem) => Ok(verify_hash_chain(&mem.snapshot(), GENESIS_CHAIN_HASH)),
        }
    }

    /// Flushes any pending pipeline buffers and file descriptors.
    pub async fn flush(&self) -> Result<(), ObservabilityError> {
        self.pipeline.flush().await;
        if let AuditBackend::Jsonl(jsonl) = &self.backend {
            jsonl.flush_file()?;
        }
        Ok(())
    }

    /// Flushes pending records and shuts down the underlying audit pipeline cleanly.
    pub async fn shutdown(&self) -> Result<(), ObservabilityError> {
        self.pipeline.shutdown().await;
        if let AuditBackend::Jsonl(jsonl) = &self.backend {
            jsonl.flush_file()?;
        }
        Ok(())
    }
}

fn matches_query(record: &AuditRecord, query: &AuditQuery) -> bool {
    if let Some(ref tenant) = query.tenant_id
        && record.tenant_id.as_deref() != Some(tenant.as_str())
    {
        return false;
    }
    if let Some(ref user_id) = query.user_id
        && record.user_id.as_deref() != Some(user_id.as_str())
    {
        return false;
    }
    if let Some(ref user_name) = query.user_name
        && record.user_name.as_deref() != Some(user_name.as_str())
    {
        return false;
    }
    if let Some(ref name) = query.name
        && record.name != *name
    {
        return false;
    }
    if let Some(ref prefix) = query.name_prefix
        && !record.name.starts_with(prefix.as_str())
    {
        return false;
    }
    if let Some(outcome) = query.outcome
        && record.outcome != outcome
    {
        return false;
    }
    if let Some(ref trace_id) = query.trace_id
        && record.otel.trace_id.as_deref() != Some(trace_id.as_str())
    {
        return false;
    }
    if let Some(ref node) = query.node
        && record.node.as_deref() != Some(node.as_str())
    {
        return false;
    }
    if let Some(since) = query.since
        && record.timestamp < since
    {
        return false;
    }
    if let Some(until) = query.until
        && record.timestamp >= until
    {
        return false;
    }
    true
}
