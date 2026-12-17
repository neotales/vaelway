//! Runtime synchronization, file/HTTP polling, LKG persistence, and TTL reaping for named IP lists.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use vaelway_admin::IpListAdminOps;
use vaelway_core::VaelwayConfig;
use vaelway_core::config::{IpListConfig, is_valid_ip_list_name};
use vaelway_core::error::VaelwayError;
use vaelway_core::ip_lists::{
    ApiBanFile, ApiIpEntry, IpListRegistry, IpListSourceKind, IpListStatus, LkgFeedFile,
};
use vaelway_core::ip_matcher::{is_catch_all_net, normalize_ip_net, parse_ip_list_text};
use vaelway_core::ipnet::IpNet;
use vaelway_core::types::{ConfigByteSize, ConfigDuration, SecretString};
use vaelway_tls::http_client::{BoundedFetchResponse, OutboundPolicy, SafeOutboundClient};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct ListWorker {
    config: IpListConfig,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(Debug, Default)]
struct HttpSyncMeta {
    etag: Option<String>,
    last_modified: Option<String>,
    fetched_at: Option<i64>,
}

#[derive(Default)]
struct ControllerState {
    configs: BTreeMap<String, IpListConfig>,
    workers: BTreeMap<String, ListWorker>,
    reaper: Option<(watch::Sender<bool>, JoinHandle<()>)>,
    http_meta: BTreeMap<String, Arc<Mutex<HttpSyncMeta>>>,
}

/// Manages lifecycle, disk persistence, background polling, and TTL reaping for [`IpListRegistry`].
pub struct IpListController {
    registry: Arc<IpListRegistry>,
    dir: PathBuf,
    state: Mutex<ControllerState>,
    list_locks: Arc<std::sync::Mutex<BTreeMap<String, Arc<Mutex<()>>>>>,
}

impl fmt::Debug for IpListController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpListController")
            .field("dir", &self.dir)
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

impl IpListController {
    /// Creates a new controller storing LKG and API ban snapshots under `<state_dir>/ip_lists/`.
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            registry: Arc::new(IpListRegistry::new()),
            dir: state_dir.as_ref().join("ip_lists"),
            state: Mutex::new(ControllerState::default()),
            list_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
        }
    }

    fn lock_for(&self, name: &str) -> Arc<Mutex<()>> {
        lock_for_map(&self.list_locks, name)
    }

    /// Returns the shared lock-free [`IpListRegistry`].
    pub fn registry(&self) -> Arc<IpListRegistry> {
        self.registry.clone()
    }

    /// Reconciles configured `ip_lists` at startup or after a hot-reload.
    pub async fn sync_config(&self, config: &VaelwayConfig) -> Result<(), VaelwayError> {
        for name in config.ip_lists.keys() {
            if !is_valid_ip_list_name(name) {
                return Err(VaelwayError::Config(format!(
                    "invalid ip_list name '{name}': must be 1..=64 chars matching [A-Za-z0-9._-]+ without '..' or path separators"
                )));
            }
        }
        tokio::fs::create_dir_all(&self.dir).await?;
        let active_names: BTreeSet<String> = config.ip_lists.keys().cloned().collect();

        let stopped = self.stop_changed_workers(&config.ip_lists).await;
        join_workers(stopped).await;

        self.registry.remove_missing(&active_names);
        {
            let mut locks = self
                .list_locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|name, _| active_names.contains(name));
        }
        let mut state = self.state.lock().await;
        state.configs.retain(|name, _| active_names.contains(name));
        state
            .http_meta
            .retain(|name, _| active_names.contains(name));

        let mut has_api_lists = false;
        for (name, list_cfg) in &config.ip_lists {
            if matches!(list_cfg, IpListConfig::Api { .. }) {
                has_api_lists = true;
            }
            let unchanged = state.configs.get(name) == Some(list_cfg)
                && (!matches!(
                    list_cfg,
                    IpListConfig::File { .. } | IpListConfig::Http { .. }
                ) || state.workers.contains_key(name));
            if unchanged {
                continue;
            }
            self.sync_list_entry(&mut state, name, list_cfg).await?;
            state.configs.insert(name.clone(), list_cfg.clone());
        }

        if has_api_lists && state.reaper.is_none() {
            state.reaper = Some(self.spawn_api_reaper());
        } else if !has_api_lists && let Some((stop, task)) = state.reaper.take() {
            let _ = stop.send(true);
            drop(state);
            let _ = task.await;
        }

        Ok(())
    }

    /// Triggers an immediate refresh of a `file` or `http` IP list and returns its updated status.
    pub async fn refresh_list(&self, name: &str) -> Result<IpListStatus, VaelwayError> {
        let (cfg, lock, meta) = {
            let state = self.state.lock().await;
            let cfg = state
                .configs
                .get(name)
                .cloned()
                .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))?;
            let lock = self.lock_for(name);
            let meta = state.http_meta.get(name).cloned();
            (cfg, lock, meta)
        };

        match cfg {
            IpListConfig::Inline { .. } | IpListConfig::Api { .. } => {
                return Err(VaelwayError::Conflict(format!(
                    "ip_list '{name}' with source {:?} does not support refresh",
                    cfg.source_kind()
                )));
            }
            IpListConfig::File {
                path,
                max_entries,
                min_entries,
                allow_catch_all,
                ..
            } => {
                let spec = FileSpec {
                    name: name.to_owned(),
                    path,
                    max_entries,
                    min_entries,
                    allow_catch_all,
                };
                let _ = refresh_file_once(&spec, &self.registry, &lock).await;
            }
            IpListConfig::Http {
                url,
                timeout,
                headers,
                allow_insecure_http,
                allow_private_ips,
                max_bytes,
                max_entries,
                min_entries,
                max_stale,
                allow_catch_all,
                ..
            } => {
                let spec = build_http_spec(
                    name,
                    &url,
                    timeout.as_duration(),
                    &headers,
                    allow_insecure_http,
                    allow_private_ips,
                    max_bytes,
                    max_entries,
                    min_entries,
                    duration_to_i64(max_stale.as_duration()),
                    allow_catch_all,
                    self.lkg_path(name)?,
                );
                let meta = meta.unwrap_or_else(|| Arc::new(Mutex::new(HttpSyncMeta::default())));
                refresh_http_once(&spec, &self.registry, &lock, &meta).await;
            }
        }

        self.registry
            .status(name)
            .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))
    }

    /// Stops all background file/HTTP pollers and the API TTL reaper cleanly.
    pub async fn shutdown(&self) {
        let (workers, reaper) = {
            let mut state = self.state.lock().await;
            let workers = std::mem::take(&mut state.workers);
            let reaper = state.reaper.take();
            (workers, reaper)
        };
        let mut tasks = Vec::with_capacity(workers.len() + usize::from(reaper.is_some()));
        for (_, worker) in workers {
            let _ = worker.stop.send(true);
            tasks.push(worker.task);
        }
        if let Some((stop, task)) = reaper {
            let _ = stop.send(true);
            tasks.push(task);
        }
        join_workers(tasks).await;
    }

    fn validated_list_path(&self, name: &str, suffix: &str) -> Result<PathBuf, VaelwayError> {
        if !is_valid_ip_list_name(name) {
            return Err(VaelwayError::Config(format!(
                "invalid ip_list name '{name}': must be 1..=64 chars matching [A-Za-z0-9._-]+ without '..' or path separators"
            )));
        }
        Ok(self.dir.join(format!("{name}.{suffix}")))
    }

    fn lkg_path(&self, name: &str) -> Result<PathBuf, VaelwayError> {
        self.validated_list_path(name, "lkg.json")
    }

    fn api_path(&self, name: &str) -> Result<PathBuf, VaelwayError> {
        self.validated_list_path(name, "api.json")
    }

    async fn sync_list_entry(
        &self,
        state: &mut ControllerState,
        name: &str,
        list_cfg: &IpListConfig,
    ) -> Result<(), VaelwayError> {
        let lock = self.lock_for(name);
        match list_cfg {
            IpListConfig::Inline {
                cidrs,
                allow_catch_all,
            } => {
                self.registry.upsert_list(
                    name,
                    IpListSourceKind::Inline,
                    cidrs.len().max(1),
                    *allow_catch_all,
                );
                self.registry
                    .update_compiled(name, cidrs, None, now_unix())?;
                set_list_metrics(name, cidrs.len(), false);
            }
            IpListConfig::File {
                path,
                poll_interval,
                max_entries,
                min_entries,
                allow_catch_all,
            } => {
                self.registry.upsert_list(
                    name,
                    IpListSourceKind::File,
                    *max_entries,
                    *allow_catch_all,
                );
                let spec = FileSpec {
                    name: name.to_owned(),
                    path: path.clone(),
                    max_entries: *max_entries,
                    min_entries: *min_entries,
                    allow_catch_all: *allow_catch_all,
                };
                let initial_sig = refresh_file_once(&spec, &self.registry, &lock).await.ok();
                let worker = spawn_file_worker(
                    list_cfg.clone(),
                    spec,
                    poll_interval.as_duration(),
                    initial_sig,
                    self.registry.clone(),
                    lock,
                );
                state.workers.insert(name.to_owned(), worker);
            }
            IpListConfig::Http { .. } => {
                self.sync_http_entry(state, name, list_cfg, lock).await?;
            }
            IpListConfig::Api {
                max_entries,
                allow_catch_all,
                ..
            } => {
                let already_api = self
                    .registry
                    .status(name)
                    .is_some_and(|st| st.source == IpListSourceKind::Api);
                self.registry.upsert_list(
                    name,
                    IpListSourceKind::Api,
                    *max_entries,
                    *allow_catch_all,
                );
                if !already_api {
                    let api_path = self.api_path(name)?;
                    load_api_into_registry(name, &api_path, &self.registry, &lock).await;
                }
                let count = self
                    .registry
                    .status(name)
                    .map_or(0, |status| status.entries);
                set_list_metrics(name, count, false);
            }
        }
        Ok(())
    }

    async fn sync_http_entry(
        &self,
        state: &mut ControllerState,
        name: &str,
        list_cfg: &IpListConfig,
        lock: Arc<Mutex<()>>,
    ) -> Result<(), VaelwayError> {
        let IpListConfig::Http {
            url,
            interval,
            timeout,
            headers,
            allow_insecure_http,
            allow_private_ips,
            max_bytes,
            max_entries,
            min_entries,
            max_stale,
            allow_catch_all,
        } = list_cfg
        else {
            return Ok(());
        };
        let lkg_path = self.lkg_path(name)?;
        let url_changed = matches!(
            state.configs.get(name),
            Some(IpListConfig::Http { url: prev_url, .. }) if prev_url != url
        );
        self.registry
            .upsert_list(name, IpListSourceKind::Http, *max_entries, *allow_catch_all);
        let meta = state
            .http_meta
            .entry(name.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(HttpSyncMeta::default())))
            .clone();
        if url_changed {
            *meta.lock().await = HttpSyncMeta::default();
            // Clear stale CIDRs from the old URL immediately; LKG for the old
            // URL is ignored by load_lkg_into_registry below.
            let _ = self.registry.update_compiled(name, &[], None, now_unix());
        }
        let max_stale_secs = duration_to_i64(max_stale.as_duration());
        load_lkg_into_registry(
            name,
            url,
            &lkg_path,
            *max_entries,
            *min_entries,
            *allow_catch_all,
            max_stale_secs,
            &self.registry,
            &meta,
        )
        .await;
        let spec = build_http_spec(
            name,
            url,
            timeout.as_duration(),
            headers,
            *allow_insecure_http,
            *allow_private_ips,
            *max_bytes,
            *max_entries,
            *min_entries,
            max_stale_secs,
            *allow_catch_all,
            lkg_path,
        );
        let worker = spawn_http_worker(
            list_cfg.clone(),
            spec,
            interval.as_duration(),
            self.registry.clone(),
            lock,
            meta,
        );
        state.workers.insert(name.to_owned(), worker);
        Ok(())
    }

    async fn stop_changed_workers(
        &self,
        next_configs: &BTreeMap<String, IpListConfig>,
    ) -> Vec<JoinHandle<()>> {
        let mut state = self.state.lock().await;
        let to_stop: Vec<String> = state
            .workers
            .iter()
            .filter_map(|(name, worker)| {
                let changed = next_configs.get(name) != Some(&worker.config);
                changed.then(|| name.clone())
            })
            .collect();
        let mut tasks = Vec::with_capacity(to_stop.len());
        for name in to_stop {
            if let Some(worker) = state.workers.remove(&name) {
                let _ = worker.stop.send(true);
                tasks.push(worker.task);
            }
        }
        tasks
    }

    async fn persist_api_list(&self, name: &str) -> Result<(), VaelwayError> {
        let Some((_, entries)) = self.registry.entries(name, 0, usize::MAX) else {
            return Ok(());
        };
        let file = ApiBanFile {
            version: 1,
            entries,
        };
        let path = self.api_path(name)?;
        let count = file.entries.len();
        write_atomic_json_async(path, file).await?;
        set_list_metrics(name, count, false);
        Ok(())
    }

    fn spawn_api_reaper(&self) -> (watch::Sender<bool>, JoinHandle<()>) {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let registry = self.registry.clone();
        let dir = self.dir.clone();
        let list_locks = self.list_locks.clone();
        let task = tokio::spawn(async move {
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    () = tokio::time::sleep(Duration::from_secs(1)) => {
                        let pruned = registry.prune_expired_api_entries(now_unix());
                        for name in pruned {
                            if !is_valid_ip_list_name(&name) {
                                continue;
                            }
                            let lock = lock_for_map(&list_locks, &name);
                            let _guard = lock.lock().await;
                            if let Some((_, entries)) = registry.entries(&name, 0, usize::MAX) {
                                let count = entries.len();
                                let path = dir.join(format!("{name}.api.json"));
                                let file = ApiBanFile { version: 1, entries };
                                if let Err(error) = write_atomic_json_async(path, file).await {
                                    tracing::warn!(list = %name, %error, "failed to persist pruned API IP list");
                                } else {
                                    set_list_metrics(&name, count, false);
                                }
                            }
                        }
                    }
                }
            }
        });
        (stop_tx, task)
    }
}

impl IpListAdminOps for IpListController {
    fn add_entry<'a>(
        &'a self,
        name: &'a str,
        cidr: IpNet,
        ttl: Option<ConfigDuration>,
        reason: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<ApiIpEntry, VaelwayError>> + Send + 'a>> {
        Box::pin(async move {
            let (default_ttl, lock) = {
                let state = self.state.lock().await;
                let cfg = state
                    .configs
                    .get(name)
                    .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))?;
                let IpListConfig::Api { default_ttl, .. } = cfg else {
                    return Err(VaelwayError::Conflict(format!(
                        "ip_list '{name}' has source {:?}, expected api",
                        cfg.source_kind()
                    )));
                };
                (*default_ttl, self.lock_for(name))
            };

            let effective_ttl = ttl.or(default_ttl);
            if effective_ttl.is_some_and(|d| d.as_duration().is_zero()) {
                return Err(VaelwayError::Config("ttl must be greater than 0".into()));
            }

            let now = now_unix();
            let expires_at =
                effective_ttl.map(|d| now.saturating_add(duration_to_i64(d.as_duration())));
            let entry = ApiIpEntry {
                cidr: normalize_ip_net(cidr),
                added_at: now,
                expires_at,
                reason,
            };

            let _guard = lock.lock().await;
            self.registry.add_api_entry(name, entry.clone())?;
            self.persist_api_list(name).await?;
            Ok(entry)
        })
    }

    fn remove_entry<'a>(
        &'a self,
        name: &'a str,
        cidr: IpNet,
    ) -> Pin<Box<dyn Future<Output = Result<bool, VaelwayError>> + Send + 'a>> {
        Box::pin(async move {
            let lock = self.lock_for(name);
            let _guard = lock.lock().await;
            let removed = self.registry.remove_api_entry(name, cidr)?;
            if removed {
                self.persist_api_list(name).await?;
            }
            Ok(removed)
        })
    }

    fn refresh<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<IpListStatus, VaelwayError>> + Send + 'a>> {
        Box::pin(async move { self.refresh_list(name).await })
    }
}

#[derive(Clone)]
struct FileSpec {
    name: String,
    path: PathBuf,
    max_entries: usize,
    min_entries: usize,
    allow_catch_all: bool,
}

#[derive(Clone)]
struct HttpSpec {
    name: String,
    url: String,
    headers: BTreeMap<String, SecretString>,
    max_entries: usize,
    min_entries: usize,
    max_stale_secs: i64,
    allow_catch_all: bool,
    lkg_path: PathBuf,
    client: Result<SafeOutboundClient, String>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal constructor mapping IpListConfig::Http fields to HttpSpec"
)]
fn build_http_spec(
    name: &str,
    url: &str,
    timeout: Duration,
    headers: &BTreeMap<String, SecretString>,
    allow_insecure_http: bool,
    allow_private_ips: bool,
    max_bytes: ConfigByteSize,
    max_entries: usize,
    min_entries: usize,
    max_stale_secs: i64,
    allow_catch_all: bool,
    lkg_path: PathBuf,
) -> HttpSpec {
    let policy = OutboundPolicy {
        allow_insecure_http,
        allow_private_ips,
        allow_link_local: false,
        connect_timeout: Duration::from_secs(10).min(timeout),
        request_timeout: timeout,
        max_response_bytes: max_bytes.as_u64(),
        custom_ca_pem: None,
    };
    let client = SafeOutboundClient::build(policy).map_err(|e| e.to_string());
    HttpSpec {
        name: name.to_owned(),
        url: url.to_owned(),
        headers: headers.clone(),
        max_entries,
        min_entries,
        max_stale_secs,
        allow_catch_all,
        lkg_path,
        client,
    }
}

type FileSignature = (Option<SystemTime>, u64);

fn spawn_file_worker(
    config: IpListConfig,
    spec: FileSpec,
    poll_interval: Duration,
    mut last_attempt_sig: Option<FileSignature>,
    registry: Arc<IpListRegistry>,
    lock: Arc<Mutex<()>>,
) -> ListWorker {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let interval = poll_interval.max(Duration::from_millis(100));
    let task = tokio::spawn(async move {
        loop {
            if *stop_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                () = tokio::time::sleep(interval) => {
                    match tokio::fs::metadata(&spec.path).await {
                        Ok(meta) => {
                            let sig = (meta.modified().ok(), meta.len());
                            if last_attempt_sig.as_ref() != Some(&sig) {
                                last_attempt_sig = Some(sig);
                                let _ = refresh_file_once(&spec, &registry, &lock).await;
                            }
                        }
                        Err(err) => {
                            let now = now_unix();
                            registry.mark_error(&spec.name, err.to_string(), now, true);
                            metrics::counter!("vaelway_ip_list_refresh_errors_total", "list" => spec.name.clone()).increment(1);
                            metrics::gauge!("vaelway_ip_list_stale", "list" => spec.name.clone()).set(1.0);
                            last_attempt_sig = None;
                        }
                    }
                }
            }
        }
    });
    ListWorker {
        config,
        stop: stop_tx,
        task,
    }
}

async fn refresh_file_once(
    spec: &FileSpec,
    registry: &IpListRegistry,
    lock: &Mutex<()>,
) -> Result<FileSignature, ()> {
    let _guard = lock.lock().await;
    let now = now_unix();
    let result = async {
        let meta = tokio::fs::metadata(&spec.path)
            .await
            .map_err(|e| e.to_string())?;
        let sig = (meta.modified().ok(), meta.len());
        let text = tokio::fs::read_to_string(&spec.path)
            .await
            .map_err(|e| e.to_string())?;
        let cidrs = parse_ip_list_text(&text, spec.max_entries, spec.allow_catch_all)?;
        if cidrs.len() < spec.min_entries {
            return Err(format!(
                "ip_list '{}' has {} entries, below min_entries ({})",
                spec.name,
                cidrs.len(),
                spec.min_entries
            ));
        }
        registry
            .update_compiled(&spec.name, &cidrs, None, now)
            .map_err(|e| e.to_string())?;
        Ok((sig, cidrs.len()))
    }
    .await;

    match result {
        Ok((sig, count)) => {
            set_list_metrics(&spec.name, count, false);
            Ok(sig)
        }
        Err(err) => {
            tracing::warn!(list = %spec.name, path = %spec.path.display(), error = %err, "failed to load file IP list");
            registry.mark_error(&spec.name, err, now, true);
            metrics::counter!("vaelway_ip_list_refresh_errors_total", "list" => spec.name.clone())
                .increment(1);
            metrics::gauge!("vaelway_ip_list_stale", "list" => spec.name.clone()).set(1.0);
            Err(())
        }
    }
}

fn spawn_http_worker(
    config: IpListConfig,
    spec: HttpSpec,
    interval: Duration,
    registry: Arc<IpListRegistry>,
    lock: Arc<Mutex<()>>,
    meta: Arc<Mutex<HttpSyncMeta>>,
) -> ListWorker {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let interval = interval.max(Duration::from_millis(100));
    let task = tokio::spawn(async move {
        if *stop_rx.borrow() {
            return;
        }
        tokio::select! {
            biased;
            _ = stop_rx.changed() => return,
            () = refresh_http_once(&spec, &registry, &lock, &meta) => {}
        }
        loop {
            if *stop_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                () = tokio::time::sleep(http_poll_delay(interval, &spec.name, SystemTime::now())) => {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        () = refresh_http_once(&spec, &registry, &lock, &meta) => {}
                    }
                }
            }
        }
    });
    ListWorker {
        config,
        stop: stop_tx,
        task,
    }
}

// Scheduling jitter is not a security primitive. Mixing the feed name with the current
// subsecond time spreads synchronized pollers without adding a randomness dependency.
fn http_poll_delay(interval: Duration, name: &str, now: SystemTime) -> Duration {
    let seed = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let hash = name.bytes().fold(seed, |hash, byte| {
        hash.wrapping_mul(1_099_511_628_211)
            .wrapping_add(u128::from(byte))
    });
    let jitter_cap = interval / 10;
    let jitter_nanos = hash % jitter_cap.as_nanos().saturating_add(1);
    let jitter = Duration::new(
        u64::try_from(jitter_nanos / 1_000_000_000).unwrap_or(u64::MAX),
        u32::try_from(jitter_nanos % 1_000_000_000).expect("subsecond nanoseconds fit u32"),
    );
    interval.saturating_add(jitter)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal LKG loader separating path, policy bounds, and sync state"
)]
async fn load_lkg_into_registry(
    name: &str,
    expected_url: &str,
    path: &Path,
    max_entries: usize,
    min_entries: usize,
    allow_catch_all: bool,
    max_stale_secs: i64,
    registry: &IpListRegistry,
    meta: &Mutex<HttpSyncMeta>,
) {
    let Ok(bytes) = tokio::fs::read(path).await else {
        return;
    };
    let lkg: LkgFeedFile = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            tracing::warn!(list = %name, path = %path.display(), %error, "ignoring corrupt LKG IP list file");
            return;
        }
    };
    if lkg
        .url
        .as_deref()
        .is_some_and(|cached_url| cached_url != expected_url)
    {
        tracing::warn!(list = %name, "ignoring LKG IP list cached for a different URL");
        *meta.lock().await = HttpSyncMeta::default();
        return;
    }
    if lkg.cidrs.len() > max_entries || lkg.cidrs.len() < min_entries {
        tracing::warn!(list = %name, "ignoring LKG IP list outside configured entry bounds");
        return;
    }
    if !allow_catch_all && lkg.cidrs.iter().any(|net| is_catch_all_net(*net)) {
        tracing::warn!(list = %name, "ignoring LKG IP list containing /0 catch-all");
        return;
    }
    if let Err(error) = registry.update_compiled(name, &lkg.cidrs, lkg.etag.clone(), lkg.fetched_at)
    {
        tracing::warn!(list = %name, %error, "failed to load LKG IP list into registry");
        return;
    }
    let stale = now_unix().saturating_sub(lkg.fetched_at) > max_stale_secs;
    registry.set_stale(name, stale);
    set_list_metrics(name, lkg.cidrs.len(), stale);
    let mut guard = meta.lock().await;
    guard.etag = lkg.etag;
    guard.last_modified = lkg.last_modified;
    guard.fetched_at = Some(lkg.fetched_at);
}

async fn refresh_http_once(
    spec: &HttpSpec,
    registry: &IpListRegistry,
    lock: &Mutex<()>,
    meta: &Mutex<HttpSyncMeta>,
) {
    let _guard = lock.lock().await;
    let now = now_unix();
    let (cur_etag, cur_lm) = {
        let guard = meta.lock().await;
        (guard.etag.clone(), guard.last_modified.clone())
    };

    let result = fetch_and_apply_http(spec, registry, meta, now, cur_etag, cur_lm).await;

    match result {
        Ok(count) => {
            set_list_metrics(&spec.name, count, false);
        }
        Err(err) => {
            tracing::warn!(list = %spec.name, url = %redact_url_for_display(&spec.url), error = %err, "HTTP IP list refresh failed");
            let fetched_at = meta.lock().await.fetched_at;
            let stale = fetched_at.is_none_or(|t| now.saturating_sub(t) > spec.max_stale_secs);
            registry.mark_error(&spec.name, err, now, stale);
            metrics::counter!("vaelway_ip_list_refresh_errors_total", "list" => spec.name.clone())
                .increment(1);
            metrics::gauge!("vaelway_ip_list_stale", "list" => spec.name.clone()).set(if stale {
                1.0
            } else {
                0.0
            });
        }
    }
}

async fn fetch_and_apply_http(
    spec: &HttpSpec,
    registry: &IpListRegistry,
    meta: &Mutex<HttpSyncMeta>,
    now: i64,
    cur_etag: Option<String>,
    cur_lm: Option<String>,
) -> Result<usize, String> {
    let client = spec.client.as_ref().map_err(Clone::clone)?;
    let response = client
        .get_bounded(
            &spec.url,
            &spec.headers,
            cur_etag.as_deref(),
            cur_lm.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;

    match response {
        BoundedFetchResponse::NotModified {
            etag,
            last_modified,
        } => {
            let next_etag = etag.or(cur_etag);
            let next_lm = last_modified.or(cur_lm);
            registry.mark_checked(&spec.name, now, next_etag.clone());
            {
                let mut guard = meta.lock().await;
                guard.etag.clone_from(&next_etag);
                guard.last_modified.clone_from(&next_lm);
                guard.fetched_at = Some(now);
            }
            if let Some((_, entries)) = registry.entries(&spec.name, 0, usize::MAX) {
                let cidrs: Vec<IpNet> = entries.into_iter().map(|e| e.cidr).collect();
                let lkg = LkgFeedFile {
                    version: 1,
                    url: Some(spec.url.clone()),
                    etag: next_etag,
                    last_modified: next_lm,
                    fetched_at: now,
                    cidrs,
                };
                write_atomic_json_async(spec.lkg_path.clone(), lkg)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok(registry.status(&spec.name).map_or(0, |s| s.entries))
        }
        BoundedFetchResponse::Modified {
            body,
            etag,
            last_modified,
            ..
        } => {
            let text = std::str::from_utf8(&body)
                .map_err(|e| format!("response is not valid UTF-8: {e}"))?;
            let cidrs = parse_ip_list_text(text, spec.max_entries, spec.allow_catch_all)?;
            if cidrs.len() < spec.min_entries {
                return Err(format!(
                    "ip_list '{}' has {} entries, below min_entries ({})",
                    spec.name,
                    cidrs.len(),
                    spec.min_entries
                ));
            }
            registry
                .update_compiled(&spec.name, &cidrs, etag.clone(), now)
                .map_err(|e| e.to_string())?;
            let lkg = LkgFeedFile {
                version: 1,
                url: Some(spec.url.clone()),
                etag: etag.clone(),
                last_modified: last_modified.clone(),
                fetched_at: now,
                cidrs: cidrs.clone(),
            };
            write_atomic_json_async(spec.lkg_path.clone(), lkg)
                .await
                .map_err(|e| e.to_string())?;
            {
                let mut guard = meta.lock().await;
                guard.etag = etag;
                guard.last_modified = last_modified;
                guard.fetched_at = Some(now);
            }
            Ok(cidrs.len())
        }
    }
}

async fn load_api_into_registry(
    name: &str,
    path: &Path,
    registry: &IpListRegistry,
    lock: &Mutex<()>,
) {
    let _guard = lock.lock().await;
    let Ok(bytes) = tokio::fs::read(path).await else {
        return;
    };
    let parsed: ApiBanFile = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            tracing::warn!(list = %name, path = %path.display(), %error, "ignoring corrupt API IP list file");
            return;
        }
    };
    let now = now_unix();
    let total_before = parsed.entries.len();
    let mut kept = Vec::new();
    for entry in parsed.entries {
        if entry.expires_at.is_some_and(|exp| exp <= now) {
            continue;
        }
        if let Err(error) = registry.add_api_entry(name, entry.clone()) {
            tracing::warn!(list = %name, %error, "skipping persisted API IP list entry");
            continue;
        }
        kept.push(entry);
    }
    if kept.len() != total_before {
        let updated = ApiBanFile {
            version: 1,
            entries: kept,
        };
        if let Err(error) = write_atomic_json_async(path.to_path_buf(), updated).await {
            tracing::warn!(list = %name, %error, "failed to rewrite pruned API IP list file");
        }
    }
}

async fn join_workers(tasks: Vec<JoinHandle<()>>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    for mut task in tasks {
        if task.is_finished() {
            if let Err(err) = task.await {
                tracing::warn!(%err, "ip_list worker failed");
            }
            continue;
        }
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!(%err, "ip_list worker failed"),
            Err(_) => {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

async fn write_atomic_json_async<T: Serialize + Send + 'static>(
    path: PathBuf,
    value: T,
) -> Result<(), VaelwayError> {
    tokio::task::spawn_blocking(move || write_atomic_json(&path, &value))
        .await
        .map_err(|err| VaelwayError::Runtime(format!("ip_list persistence task failed: {err}")))?
}

fn write_atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<(), VaelwayError> {
    let parent = path.parent().ok_or_else(|| {
        VaelwayError::Runtime(format!("invalid ip_list state path: {}", path.display()))
    })?;
    fs::create_dir_all(parent)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("ip_list");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let payload = serde_json::to_vec_pretty(value).map_err(|err| {
        VaelwayError::Runtime(format!("failed to serialize ip_list state: {err}"))
    })?;

    let write_res = (|| -> std::io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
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
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn set_list_metrics(name: &str, entries: usize, stale: bool) {
    let entries_f64 = f64::from(u32::try_from(entries).unwrap_or(u32::MAX));
    metrics::gauge!("vaelway_ip_list_entries", "list" => name.to_owned()).set(entries_f64);
    metrics::gauge!("vaelway_ip_list_stale", "list" => name.to_owned()).set(if stale {
        1.0
    } else {
        0.0
    });
}

/// Strips userinfo, query, and fragment from `raw` for display/logging.
pub(crate) fn redact_url_for_display(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return "[invalid url]".to_owned();
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return "[invalid url]".to_owned();
    }
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host = authority.rsplit('@').next().unwrap_or_default();
    if host.is_empty() {
        return "[invalid url]".to_owned();
    }
    format!("{scheme}://{host}{path}")
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn duration_to_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

fn lock_for_map(
    map: &std::sync::Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    name: &str,
) -> Arc<Mutex<()>> {
    map.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(name.to_owned())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    // Private scheduling calculation: deterministic inputs verify the jitter bounds.
    #[test]
    fn http_poll_jitter_is_bounded_and_varies_between_feeds() {
        let interval = Duration::from_mins(15);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(123);
        let first = http_poll_delay(interval, "first", now);
        let second = http_poll_delay(interval, "second", now);
        for delay in [first, second] {
            assert!(delay >= interval);
            assert!(delay <= interval + interval / 10);
        }
        assert_ne!(first, second);
        assert_eq!(http_poll_delay(Duration::ZERO, "zero", now), Duration::ZERO);
    }

    // Private cache loader: a newly tightened min_entries must also apply on restart.
    #[tokio::test]
    async fn load_lkg_enforces_min_entries_without_replacing_active_matcher() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("feed.lkg.json");
        let registry = IpListRegistry::new();
        registry.upsert_list("feed", IpListSourceKind::Http, 10, false);
        let previous = "198.51.100.0/24".parse().unwrap();
        registry
            .update_compiled("feed", &[previous], None, 123)
            .unwrap();
        let lkg = LkgFeedFile {
            version: 1,
            url: Some("https://example.com/feed".into()),
            etag: Some("\"undersized\"".into()),
            last_modified: None,
            fetched_at: now_unix(),
            cidrs: vec!["192.0.2.0/24".parse().unwrap()],
        };
        write_atomic_json(&path, &lkg).unwrap();
        let meta = Mutex::new(HttpSyncMeta::default());
        load_lkg_into_registry(
            "feed",
            "https://example.com/feed",
            &path,
            10,
            2,
            false,
            3600,
            &registry,
            &meta,
        )
        .await;
        assert!(registry.contains_in_list("feed", "198.51.100.1".parse().unwrap()));
        assert!(!registry.contains_in_list("feed", "192.0.2.1".parse().unwrap()));
        assert_eq!(meta.lock().await.etag, None);
    }

    #[tokio::test]
    async fn load_lkg_rejects_mapped_catch_all_and_mismatched_url() {
        let dir = tempfile::tempdir().unwrap();
        let registry = IpListRegistry::new();
        registry.upsert_list("feed", IpListSourceKind::Http, 10, false);
        let meta = Mutex::new(HttpSyncMeta {
            etag: Some("\"old-etag\"".to_owned()),
            last_modified: Some("Wed, 01 Jan 2025 00:00:00 GMT".to_owned()),
            fetched_at: Some(100),
        });

        let mapped_path = dir.path().join("mapped.lkg.json");
        let mapped_lkg = LkgFeedFile {
            version: 1,
            url: Some("https://feeds.example.com/list.txt".to_owned()),
            etag: Some("\"v1\"".to_owned()),
            last_modified: None,
            fetched_at: now_unix(),
            cidrs: vec!["::ffff:0.0.0.0/96".parse().unwrap()],
        };
        write_atomic_json(&mapped_path, &mapped_lkg).unwrap();
        load_lkg_into_registry(
            "feed",
            "https://feeds.example.com/list.txt",
            &mapped_path,
            10,
            0,
            false,
            3600,
            &registry,
            &meta,
        )
        .await;
        assert_eq!(registry.status("feed").unwrap().entries, 0);

        let valid_path = dir.path().join("other-url.lkg.json");
        let other_url_lkg = LkgFeedFile {
            version: 1,
            url: Some("https://feeds.example.com/old.txt".to_owned()),
            etag: Some("\"old\"".to_owned()),
            last_modified: Some("Thu, 02 Jan 2025 00:00:00 GMT".to_owned()),
            fetched_at: now_unix(),
            cidrs: vec!["192.0.2.0/24".parse().unwrap()],
        };
        write_atomic_json(&valid_path, &other_url_lkg).unwrap();
        load_lkg_into_registry(
            "feed",
            "https://feeds.example.com/new.txt",
            &valid_path,
            10,
            0,
            false,
            3600,
            &registry,
            &meta,
        )
        .await;
        assert_eq!(registry.status("feed").unwrap().entries, 0);
        let meta_guard = meta.lock().await;
        assert_eq!(meta_guard.etag, None);
        assert_eq!(meta_guard.last_modified, None);
        assert_eq!(meta_guard.fetched_at, None);
    }

    #[test]
    fn redact_url_strips_userinfo_query_and_fragment() {
        assert_eq!(
            redact_url_for_display("https://user:pass@127.0.0.1:8443/list?token=supersecret#frag"),
            "https://127.0.0.1:8443/list"
        );
        assert_eq!(redact_url_for_display("not a url"), "[invalid url]");
        assert!(
            !redact_url_for_display("https://user:pass@example.com/x?token=supersecret")
                .contains("supersecret")
        );
    }

    #[tokio::test]
    async fn http_refresh_error_does_not_leak_url_secrets_into_status() {
        let registry = IpListRegistry::new();
        registry.upsert_list("feed", IpListSourceKind::Http, 100, false);
        let dir = tempfile::tempdir().unwrap();
        let spec = build_http_spec(
            "feed",
            "http://user:pass@127.0.0.1:1/list?token=supersecret",
            Duration::from_millis(200),
            &BTreeMap::new(),
            true,
            true,
            ConfigByteSize::from_bytes(1024 * 1024),
            100,
            0,
            3600,
            false,
            dir.path().join("feed.lkg.json"),
        );
        let lock = Mutex::new(());
        let meta = Mutex::new(HttpSyncMeta::default());
        refresh_http_once(&spec, &registry, &lock, &meta).await;
        let status = registry.status("feed").unwrap();
        let err = status.last_error.unwrap_or_default();
        assert!(!err.contains("supersecret"), "{err}");
        assert!(!err.contains("pass"), "{err}");
        assert!(!err.contains("user"), "{err}");
    }

    #[tokio::test]
    async fn changing_http_url_clears_old_cidrs_immediately() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        // Plain HTTP server serving one CIDR list.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = "192.0.2.0/24\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let controller = IpListController::new(dir.path());
        let make_cfg = |url: String| {
            let mut cfg = VaelwayConfig::default();
            cfg.ip_lists.insert(
                "feed".into(),
                IpListConfig::Http {
                    url,
                    interval: ConfigDuration::from_secs(3600),
                    timeout: ConfigDuration::from_secs(3),
                    headers: BTreeMap::new(),
                    allow_insecure_http: true,
                    allow_private_ips: true,
                    max_bytes: ConfigByteSize::from_bytes(1024 * 1024),
                    max_entries: 100,
                    min_entries: 0,
                    max_stale: ConfigDuration::from_secs(3600),
                    allow_catch_all: false,
                },
            );
            cfg
        };
        controller
            .sync_config(&make_cfg(format!("http://127.0.0.1:{port}/list.txt")))
            .await
            .unwrap();
        // Wait for initial worker fetch.
        for _ in 0..50 {
            if controller
                .registry()
                .status("feed")
                .is_some_and(|s| s.entries == 1)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(controller.registry().status("feed").unwrap().entries, 1);
        // Change to an unreachable URL: old CIDRs must clear at sync time.
        controller
            .sync_config(&make_cfg("http://127.0.0.1:1/other.txt".into()))
            .await
            .unwrap();
        let status = controller.registry().status("feed").unwrap();
        assert_eq!(status.entries, 0, "{status:?}");
        assert!(
            !controller
                .registry()
                .contains_in_list("feed", "192.0.2.5".parse().unwrap())
        );
        controller.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn sync_config_rejects_invalid_ip_list_name_and_stalled_http_shutdown_is_fast() {
        let dir = tempfile::tempdir().unwrap();
        let controller = IpListController::new(dir.path());
        let mut bad_cfg = VaelwayConfig::default();
        bad_cfg.ip_lists.insert(
            "../escape".to_owned(),
            IpListConfig::Api {
                max_entries: 10,
                default_ttl: None,
                allow_catch_all: false,
            },
        );
        assert!(controller.sync_config(&bad_cfg).await.is_err());

        // Hanging HTTP listener that accepts connections and never sends a response.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let mut cfg = VaelwayConfig::default();
        cfg.ip_lists.insert(
            "stalled".to_owned(),
            IpListConfig::Http {
                url: format!("http://{addr}/slow.txt"),
                interval: ConfigDuration::from_secs(60),
                timeout: ConfigDuration::from_secs(30),
                headers: BTreeMap::new(),
                allow_insecure_http: true,
                allow_private_ips: true,
                max_bytes: ConfigByteSize::from_bytes(1024 * 1024),
                max_entries: 100,
                min_entries: 1,
                max_stale: ConfigDuration::from_secs(3600),
                allow_catch_all: false,
            },
        );
        controller.sync_config(&cfg).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::timeout(Duration::from_secs(1), controller.shutdown())
            .await
            .expect("shutdown must cancel stalled HTTP worker immediately");
        accept_task.abort();
    }
}
