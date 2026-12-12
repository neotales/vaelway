//! Hot-reloading [`vaelway_core::ConfigProvider`] backed by [`neotales_config::reload::Reload`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use neotales_config::Reload;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use vaelway_core::traits::{ConfigPatch, ConfigProvider, ProviderHealth};
use vaelway_core::{RuntimeSnapshot, VaelwayConfig, VaelwayError};

use crate::loader::{ConfigLoader, LoadOptions, LoadedConfig};

/// Default merge priority for the file configuration provider (`file = 100`).
pub const DEFAULT_FILE_PROVIDER_PRIORITY: u16 = 100;

/// Default filesystem polling interval used by [`FileConfigProvider`].
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);

struct ProviderState {
    reload: Option<Reload>,
    last_good: Option<LoadedConfig>,
    health: ProviderHealth,
    /// Tracks when the latest snapshot arrived from `Reload` but failed semantic validation
    /// or env expansion, so clearing `reload.last_error()` doesn't falsely clear that error.
    semantic_error: Option<String>,
}

/// File-backed [`ConfigProvider`] using [`neotales_config::reload::Reload`] for atomic snapshots,
/// watched-file polling, and hot-reload [`ConfigPatch`] emissions.
pub struct FileConfigProvider {
    name: String,
    priority: u16,
    poll_interval: Duration,
    options: LoadOptions,
    state: Arc<Mutex<ProviderState>>,
    shutdown_tx: watch::Sender<bool>,
    watch_running: Arc<AtomicBool>,
    watch_done: Arc<Notify>,
}

impl fmt::Debug for FileConfigProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileConfigProvider")
            .field("name", &self.name)
            .field("priority", &self.priority)
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl FileConfigProvider {
    /// Creates a new [`FileConfigProvider`] using `options`.
    pub fn new(options: LoadOptions) -> Self {
        let name = "file".to_owned();
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            name: name.clone(),
            priority: DEFAULT_FILE_PROVIDER_PRIORITY,
            poll_interval: DEFAULT_POLL_INTERVAL,
            options,
            state: Arc::new(Mutex::new(ProviderState {
                reload: None,
                last_good: None,
                health: ProviderHealth {
                    name,
                    healthy: false,
                    degraded: false,
                    message: Some("not yet loaded".to_owned()),
                    last_sync: None,
                },
                semantic_error: None,
            })),
            shutdown_tx,
            watch_running: Arc::new(AtomicBool::new(false)),
            watch_done: Arc::new(Notify::new()),
        }
    }

    /// Overrides the provider name (defaults to `"file"`).
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        if let Ok(mut state) = self.state.try_lock() {
            state.health.name.clone_from(&name);
        }
        self.name = name;
        self
    }

    /// Overrides the patch merge priority (defaults to `100`).
    #[must_use]
    pub const fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }

    /// Overrides the file polling interval (defaults to `500ms`).
    #[must_use]
    pub const fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Returns the most recent valid [`LoadedConfig`], if one has been loaded.
    pub async fn last_good(&self) -> Option<LoadedConfig> {
        self.state.lock().await.last_good.clone()
    }

    /// Returns the most recent valid [`VaelwayConfig`], if one has been loaded.
    pub async fn current_config(&self) -> Option<VaelwayConfig> {
        self.state
            .lock()
            .await
            .last_good
            .as_ref()
            .map(|l| l.config.clone())
    }

    async fn ensure_loaded(&self) -> Result<(Reload, LoadedConfig), VaelwayError> {
        {
            let guard = self.state.lock().await;
            if let (Some(reload), Some(loaded)) = (&guard.reload, &guard.last_good) {
                return Ok((reload.clone(), loaded.clone()));
            }
        }

        let built = ConfigLoader::build_reloadable(&self.options);
        match built {
            Ok((reload, loaded)) => {
                let mut guard = self.state.lock().await;
                guard.reload = Some(reload.clone());
                guard.last_good = Some(loaded.clone());
                guard.semantic_error = None;
                let sync_ts =
                    RuntimeSnapshot::compile("sync", 0, VaelwayConfig::default(), &BTreeMap::new())
                        .ok()
                        .map(|snap| snap.built_at);
                guard.health = ProviderHealth {
                    name: self.name.clone(),
                    healthy: true,
                    degraded: false,
                    message: None,
                    last_sync: sync_ts,
                };
                Ok((reload, loaded))
            }
            Err(err) => {
                let msg = err.to_string();
                let mut guard = self.state.lock().await;
                guard.health = ProviderHealth {
                    name: self.name.clone(),
                    healthy: false,
                    degraded: guard.last_good.is_some(),
                    message: Some(msg),
                    last_sync: guard.health.last_sync,
                };
                Err(VaelwayError::from(err))
            }
        }
    }
    async fn handle_poll_update(
        &self,
        reload: &Reload,
        next_snapshot: Option<neotales_config::Config>,
        tx: &mpsc::Sender<ConfigPatch>,
    ) -> bool {
        if let Some(snapshot) = next_snapshot {
            match ConfigLoader::process_snapshot(&snapshot, &self.options) {
                Ok(loaded) => {
                    let sync_ts = RuntimeSnapshot::compile(
                        "sync",
                        0,
                        VaelwayConfig::default(),
                        &BTreeMap::new(),
                    )
                    .ok()
                    .map(|snap| snap.built_at);
                    let patch = loaded.to_config_patch(&self.name, self.priority);
                    {
                        let mut guard = self.state.lock().await;
                        guard.last_good = Some(loaded);
                        guard.semantic_error = None;
                        guard.health = ProviderHealth {
                            name: self.name.clone(),
                            healthy: true,
                            degraded: false,
                            message: None,
                            last_sync: sync_ts,
                        };
                    }
                    if tx.send(patch).await.is_err() {
                        return false;
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    tracing::warn!(
                        provider = %self.name,
                        error = %msg,
                        "config reload rejected; keeping last known good configuration"
                    );
                    let mut guard = self.state.lock().await;
                    guard.semantic_error = Some(msg.clone());
                    guard.health = ProviderHealth {
                        name: self.name.clone(),
                        healthy: false,
                        degraded: guard.last_good.is_some(),
                        message: Some(msg),
                        last_sync: guard.health.last_sync,
                    };
                }
            }
        } else if let Some(reload_err) = reload.last_error() {
            let msg = reload_err.to_string();
            let mut guard = self.state.lock().await;
            if guard.health.healthy || guard.health.message.as_deref() != Some(msg.as_str()) {
                tracing::warn!(
                    provider = %self.name,
                    error = %msg,
                    "config source reload error; keeping last known good configuration"
                );
                guard.health = ProviderHealth {
                    name: self.name.clone(),
                    healthy: false,
                    degraded: guard.last_good.is_some(),
                    message: Some(msg),
                    last_sync: guard.health.last_sync,
                };
            }
        } else {
            let mut guard = self.state.lock().await;
            if !guard.health.healthy && guard.semantic_error.is_none() && guard.last_good.is_some()
            {
                guard.health = ProviderHealth {
                    name: self.name.clone(),
                    healthy: true,
                    degraded: false,
                    message: None,
                    last_sync: guard.health.last_sync,
                };
            }
        }
        true
    }
}

#[async_trait]
impl ConfigProvider for FileConfigProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn initial_load(&self) -> Result<ConfigPatch, VaelwayError> {
        let (_, loaded) = self.ensure_loaded().await?;
        Ok(loaded.to_config_patch(&self.name, self.priority))
    }

    async fn watch(&self, tx: mpsc::Sender<ConfigPatch>) -> Result<(), VaelwayError> {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            return Ok(());
        }

        let (reload, _) = self.ensure_loaded().await?;
        let subscription = reload.subscribe();

        let watcher =
            if reload.watched_path_count() > 0 {
                let interval = self.poll_interval.max(Duration::from_millis(10));
                Some(reload.start_watching(interval).map_err(|err| {
                    VaelwayError::Config(format!("failed to start watcher: {err}"))
                })?)
            } else {
                None
            };

        self.watch_running.store(true, Ordering::SeqCst);

        let check_interval = self
            .poll_interval
            .clamp(Duration::from_millis(10), Duration::from_millis(50));

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let next_snapshot = subscription.try_recv().ok();
            if !self.handle_poll_update(&reload, next_snapshot, &tx).await {
                break;
            }

            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(check_interval) => {}
            }
        }

        if let Some(w) = watcher {
            let _ = tokio::task::spawn_blocking(move || w.stop()).await;
        }
        self.watch_running.store(false, Ordering::SeqCst);
        self.watch_done.notify_waiters();
        Ok(())
    }

    async fn health(&self) -> ProviderHealth {
        let guard = self.state.lock().await;
        if let Some(reload) = &guard.reload
            && let Some(err) = reload.last_error()
        {
            return ProviderHealth {
                name: self.name.clone(),
                healthy: false,
                degraded: guard.last_good.is_some(),
                message: Some(err.to_string()),
                last_sync: guard.health.last_sync,
            };
        }
        guard.health.clone()
    }

    async fn shutdown(&self) -> Result<(), VaelwayError> {
        let _ = self.shutdown_tx.send(true);
        if self.watch_running.load(Ordering::SeqCst) {
            let _ = tokio::time::timeout(Duration::from_secs(5), self.watch_done.notified()).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{ConfigFormat, render_starter_config};
    use std::io::Write;
    use std::path::Path;
    use std::time::SystemTime;
    use tempfile::{NamedTempFile, tempdir};

    fn atomic_write(path: &Path, contents: impl AsRef<[u8]>) {
        let mut temp = NamedTempFile::new_in(path.parent().unwrap()).unwrap();
        temp.write_all(contents.as_ref()).unwrap();
        // Ensure even filesystems with coarse timestamp resolution detect each edit.
        let modified = path
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map_or(SystemTime::now(), |previous| {
                SystemTime::now().max(previous + Duration::from_secs(1))
            });
        temp.as_file().set_modified(modified).unwrap();
        temp.persist(path).unwrap();
    }

    async fn wait_until_unhealthy(provider: &FileConfigProvider, needle: Option<&str>) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let h = provider.health().await;
                let needle_ok =
                    needle.is_none_or(|n| h.message.as_deref().is_some_and(|m| m.contains(n)));
                if !h.healthy && needle_ok {
                    assert!(h.degraded);
                    assert!(h.message.is_some());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("health should become unhealthy");
    }

    #[tokio::test]
    async fn hot_reload_emits_patch_on_valid_edit_and_preserves_last_good_on_invalid_edit() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("vaelway.ucl");
        atomic_write(&cfg_path, render_starter_config(ConfigFormat::Ucl));

        let opts = LoadOptions::for_file(&cfg_path).with_env_prefix(None);
        let provider =
            Arc::new(FileConfigProvider::new(opts).with_poll_interval(Duration::from_millis(25)));

        let initial = provider.initial_load().await.expect("initial load");
        assert_eq!(initial.source_name, "file");
        assert_eq!(initial.priority, 100);
        assert!(initial.services.contains_key("app"));
        assert!(provider.health().await.healthy);

        let (tx, mut rx) = mpsc::channel(8);
        let watch_provider = Arc::clone(&provider);
        let watch_handle = tokio::spawn(async move { watch_provider.watch(tx).await });

        tokio::time::sleep(Duration::from_millis(40)).await;

        let updated_ucl =
            render_starter_config(ConfigFormat::Ucl).replace("127.0.0.1:3000", "127.0.0.1:4000");
        atomic_write(&cfg_path, &updated_ucl);

        let patch = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("patch timeout")
            .expect("patch channel open");
        assert_eq!(patch.services["app"].upstreams[0].address, "127.0.0.1:4000");
        assert!(provider.health().await.healthy);

        // Invalid syntax edit -> unhealthy/degraded, preserves last good config
        atomic_write(&cfg_path, "version = \"unterminated");
        wait_until_unhealthy(&provider, None).await;
        assert_eq!(
            provider.current_config().await.unwrap().services["app"].upstreams[0].address,
            "127.0.0.1:4000"
        );
        assert!(rx.try_recv().is_err());

        // Invalid semantic validation edit -> preserves last good and stays unhealthy
        atomic_write(
            &cfg_path,
            "version = 99\nservices \"app\" { upstreams = [{ address = \"127.0.0.1:4000\" }] }\n",
        );
        wait_until_unhealthy(&provider, Some("validation")).await;
        assert_eq!(provider.current_config().await.unwrap().version, 1);

        // Valid edit recovers health and emits new patch
        atomic_write(
            &cfg_path,
            updated_ucl.replace("127.0.0.1:4000", "127.0.0.1:5000"),
        );
        let patch2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("recovery patch timeout")
            .expect("channel open");
        assert_eq!(
            patch2.services["app"].upstreams[0].address,
            "127.0.0.1:5000"
        );
        assert!(provider.health().await.healthy);

        provider.shutdown().await.expect("shutdown");
        watch_handle
            .await
            .expect("watch task join")
            .expect("watch ok");
    }
}
