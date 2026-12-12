//! Resilient Docker Engine [`ConfigProvider`] backed by `bollard` and `neotales-retry`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bollard::models::{ContainerSummary, EventMessage, EventMessageTypeEnum};
use bollard::query_parameters::{EventsOptionsBuilder, ListContainersOptionsBuilder};
use bollard::{API_DEFAULT_VERSION, Docker};
use futures_util::StreamExt;
use neotales_retry::{Delay, RetryPolicy};
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use tracing::{debug, info, warn};
use vaelway_core::config::DockerProviderConfig;
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{ConfigPatch, ConfigProvider, ProviderHealth};

use crate::labels::{DOCKER_PATCH_PRIORITY, DOCKER_SOURCE_NAME, parse_containers};

const CLIENT_TIMEOUT_SECS: u64 = 15;
const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(1);
const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(30);
const DEFAULT_POLL_FALLBACK: Duration = Duration::from_secs(30);

/// Live Docker Engine configuration provider implementing [`vaelway_core::traits::ConfigProvider`].
///
/// Discovers containers using `vaelway.*` labels, subscribes to Docker container lifecycle events
/// (`start`, `stop`, `die`, `destroy`, `pause`, `unpause`, `health_status`), performs periodic
/// fallback reconciliation, and degrades gracefully when the Docker daemon is unavailable.
#[derive(Debug)]
pub struct DockerConfigProvider {
    config: DockerProviderConfig,
    health: Arc<RwLock<ProviderHealth>>,
    last_patch: Arc<Mutex<Option<ConfigPatch>>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    backoff_base: Duration,
    backoff_max: Duration,
    rng_state: Arc<AtomicU64>,
}

impl DockerConfigProvider {
    /// Creates a new [`DockerConfigProvider`] from [`DockerProviderConfig`].
    pub fn new(config: DockerProviderConfig) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0x9e37_79b9_7f4a_7c15_u64, |d| {
                u64::try_from(d.as_nanos()).unwrap_or(u64::MAX) ^ 0x9e37_79b9_7f4a_7c15_u64
            })
            .max(1);

        Self {
            config,
            health: Arc::new(RwLock::new(ProviderHealth {
                name: DOCKER_SOURCE_NAME.to_owned(),
                healthy: false,
                degraded: false,
                message: Some("initializing".to_owned()),
                last_sync: None,
            })),
            last_patch: Arc::new(Mutex::new(None)),
            shutdown_tx,
            shutdown_rx,
            backoff_base: DEFAULT_BACKOFF_BASE,
            backoff_max: DEFAULT_BACKOFF_MAX,
            rng_state: Arc::new(AtomicU64::new(seed)),
        }
    }

    /// Overrides the reconnect jittered-exponential backoff bounds (defaults to `1s` -> `30s`).
    #[must_use]
    pub fn with_reconnect_backoff(mut self, base: Duration, max: Duration) -> Self {
        self.backoff_base = base.max(Duration::from_millis(1));
        self.backoff_max = max.max(self.backoff_base);
        self
    }

    fn next_random_u64(&self) -> u64 {
        let mut prev = self.rng_state.load(Ordering::Relaxed);
        loop {
            let mut x = prev.max(1);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            match self.rng_state.compare_exchange_weak(
                prev,
                x,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return x,
                Err(actual) => prev = actual,
            }
        }
    }

    async fn set_healthy(&self, container_count: usize) {
        let mut guard = self.health.write().await;
        *guard = ProviderHealth {
            name: DOCKER_SOURCE_NAME.to_owned(),
            healthy: true,
            degraded: false,
            message: Some(format!("synced {container_count} running container(s)")),
            last_sync: None,
        };
    }

    async fn set_degraded(&self, message: String) {
        let mut guard = self.health.write().await;
        *guard = ProviderHealth {
            name: DOCKER_SOURCE_NAME.to_owned(),
            healthy: false,
            degraded: true,
            message: Some(message),
            last_sync: None,
        };
    }

    async fn sync_once(&self, client: &Docker) -> Result<ConfigPatch, VaelwayError> {
        let containers = list_running_containers(client).await?;
        let container_count = containers.len();
        let patch = parse_containers(&containers, &self.config);
        self.set_healthy(container_count).await;
        metrics::counter!("vaelway_docker_syncs_total").increment(1);
        Ok(patch)
    }

    /// Emits `patch` onto `tx` only if it differs from the previously emitted patch.
    ///
    /// Returns `Ok(true)` if the caller should continue watching, `Ok(false)` if `tx` is closed.
    async fn emit_if_changed(
        &self,
        tx: &mpsc::Sender<ConfigPatch>,
        patch: ConfigPatch,
    ) -> Result<bool, VaelwayError> {
        let mut last = self.last_patch.lock().await;
        if last.as_ref() == Some(&patch) {
            debug!("docker config patch unchanged; skipping emit");
            return Ok(true);
        }
        *last = Some(patch.clone());
        drop(last);

        Ok(tx.send(patch).await.is_ok())
    }

    async fn connect_and_sync_with_backoff(
        &self,
        tx: &mpsc::Sender<ConfigPatch>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Option<Docker> {
        let policy = RetryPolicy::new(
            u32::MAX,
            Delay::JitteredExponential {
                base: self.backoff_base,
                max: self.backoff_max,
            },
        )
        .expect("retry max_attempts is non-zero");

        let outcome: Result<Option<Docker>, VaelwayError> = policy
            .run_async_with_checkpoint(
                || {
                    let endpoint = self.config.endpoint.clone();
                    let is_shutting_down = *shutdown_rx.borrow();
                    async move {
                        if is_shutting_down || tx.is_closed() {
                            return Ok(None);
                        }
                        let client =
                            connect_docker(&endpoint, self.config.api_version.as_deref()).await?;
                        let patch = self.sync_once(&client).await?;
                        if !self.emit_if_changed(tx, patch).await? {
                            return Ok(None);
                        }
                        Ok(Some(client))
                    }
                },
                |_err| !*shutdown_rx.borrow() && !tx.is_closed(),
                || self.next_random_u64(),
                |wait| {
                    let mut rx = shutdown_rx.clone();
                    async move {
                        if *rx.borrow() {
                            return;
                        }
                        tokio::select! {
                            () = tokio::time::sleep(wait) => {}
                            _ = rx.changed() => {}
                        }
                    }
                },
                |attempt, wait| {
                    metrics::counter!("vaelway_docker_reconnects_total").increment(1);
                    warn!(
                        endpoint = %self.config.endpoint,
                        attempt,
                        backoff_ms = wait.as_millis(),
                        "docker connection unavailable; retrying with jittered exponential backoff"
                    );
                },
                || std::future::ready(()),
            )
            .await;

        match outcome {
            Ok(client) => client,
            Err(err) => {
                self.set_degraded(err.to_string()).await;
                None
            }
        }
    }
}

#[async_trait::async_trait]
impl ConfigProvider for DockerConfigProvider {
    fn name(&self) -> &str {
        DOCKER_SOURCE_NAME
    }

    async fn initial_load(&self) -> Result<ConfigPatch, VaelwayError> {
        let result =
            match connect_docker(&self.config.endpoint, self.config.api_version.as_deref()).await {
                Ok(client) => self.sync_once(&client).await,
                Err(err) => Err(err),
            };

        match result {
            Ok(patch) => {
                let mut last = self.last_patch.lock().await;
                *last = Some(patch.clone());
                Ok(patch)
            }
            Err(err) => {
                metrics::counter!("vaelway_docker_errors_total").increment(1);
                warn!(
                    endpoint = %self.config.endpoint,
                    error = %err,
                    "docker daemon unreachable during initial_load; degrading gracefully with empty patch"
                );
                self.set_degraded(err.to_string()).await;
                Ok(ConfigPatch::empty(
                    DOCKER_SOURCE_NAME,
                    DOCKER_PATCH_PRIORITY,
                ))
            }
        }
    }

    async fn watch(&self, tx: mpsc::Sender<ConfigPatch>) -> Result<(), VaelwayError> {
        let mut shutdown_rx = self.shutdown_rx.clone();
        let poll_interval_dur = if self.config.poll_fallback_interval.as_duration().is_zero() {
            DEFAULT_POLL_FALLBACK
        } else {
            self.config.poll_fallback_interval.as_duration()
        };

        loop {
            if *shutdown_rx.borrow() || tx.is_closed() {
                return Ok(());
            }

            let Some(client) = self
                .connect_and_sync_with_backoff(&tx, &mut shutdown_rx)
                .await
            else {
                return Ok(());
            };

            info!(endpoint = %self.config.endpoint, "connected to docker event stream");

            let mut filters = HashMap::new();
            filters.insert("type", vec!["container"]);
            let events_options = EventsOptionsBuilder::default().filters(&filters).build();
            let mut event_stream = std::pin::pin!(client.events(Some(events_options)));

            let mut poll_ticker = tokio::time::interval(poll_interval_dur);
            poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume the immediate first tick since `connect_and_sync_with_backoff` just synced.
            poll_ticker.tick().await;

            let mut stream_healthy = false;
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return Ok(());
                        }
                    }
                    maybe_event = event_stream.next() => {
                        match maybe_event {
                            Some(Ok(event)) => {
                                stream_healthy = true;
                                if is_relevant_container_event(&event) {
                                    debug!(
                                        action = ?event.action,
                                        "received relevant docker container event; resyncing"
                                    );
                                    match self.sync_once(&client).await {
                                        Ok(patch) => {
                                            if !self.emit_if_changed(&tx, patch).await? {
                                                return Ok(());
                                            }
                                        }
                                        Err(err) => {
                                            metrics::counter!("vaelway_docker_errors_total").increment(1);
                                            warn!(error = %err, "docker resync failed after container event");
                                            self.set_degraded(err.to_string()).await;
                                            break;
                                        }
                                    }
                                }
                            }
                            Some(Err(err)) => {
                                metrics::counter!("vaelway_docker_errors_total").increment(1);
                                warn!(error = %err, "docker event stream error; reconnecting");
                                self.set_degraded(err.to_string()).await;
                                break;
                            }
                            None => {
                                warn!("docker event stream ended unexpectedly; reconnecting");
                                self.set_degraded("docker event stream closed".to_owned()).await;
                                break;
                            }
                        }
                    }
                    _ = poll_ticker.tick() => {
                        stream_healthy = true;
                        match self.sync_once(&client).await {
                            Ok(patch) => {
                                if !self.emit_if_changed(&tx, patch).await? {
                                    return Ok(());
                                }
                            }
                            Err(err) => {
                                metrics::counter!("vaelway_docker_errors_total").increment(1);
                                warn!(error = %err, "docker fallback poll failed; reconnecting");
                                self.set_degraded(err.to_string()).await;
                                break;
                            }
                        }
                    }
                }
            }

            if !stream_healthy && !*shutdown_rx.borrow() {
                tokio::select! {
                    () = tokio::time::sleep(self.backoff_base) => {}
                    _ = shutdown_rx.changed() => {}
                }
            }
        }
    }

    async fn health(&self) -> ProviderHealth {
        self.health.read().await.clone()
    }

    async fn shutdown(&self) -> Result<(), VaelwayError> {
        let _ = self.shutdown_tx.send(true);
        Ok(())
    }
}

async fn connect_docker(endpoint: &str, api_version: Option<&str>) -> Result<Docker, VaelwayError> {
    let explicit = api_version.filter(|v| *v != "auto");
    let version = if let Some(raw) = explicit {
        let (major, minor) = raw
            .split_once('.')
            .ok_or_else(|| VaelwayError::Docker("API version must be major.minor".into()))?;
        bollard::ClientVersion {
            major_version: major
                .parse()
                .map_err(|_| VaelwayError::Docker("invalid API major version".into()))?,
            minor_version: minor
                .parse()
                .map_err(|_| VaelwayError::Docker("invalid API minor version".into()))?,
        }
    } else {
        *API_DEFAULT_VERSION
    };
    let trimmed = endpoint.trim();
    let client = if trimmed.starts_with("unix://") || trimmed.starts_with('/') {
        #[cfg(unix)]
        {
            Docker::connect_with_unix(trimmed, CLIENT_TIMEOUT_SECS, &version)
                .map_err(|err| VaelwayError::Docker(format!("unix socket connect failed: {err}")))
        }
        #[cfg(not(unix))]
        {
            Err(VaelwayError::Docker(
                "Unix socket Docker endpoints are unsupported on this platform; use http:// or tcp://"
                    .into(),
            ))
        }
    } else if trimmed.starts_with("http://") || trimmed.starts_with("tcp://") {
        Docker::connect_with_http(trimmed, CLIENT_TIMEOUT_SECS, &version)
            .map_err(|err| VaelwayError::Docker(format!("http connect failed: {err}")))
    } else {
        Err(VaelwayError::Docker(format!(
            "unsupported docker endpoint scheme '{trimmed}' (expected unix:// or http://)"
        )))
    }?;
    if explicit.is_some() {
        return Ok(versioned_client(client));
    }
    match client.clone().negotiate_version().await {
        Ok(negotiated) => Ok(versioned_client(negotiated)),
        Err(error) => {
            debug!(%error, "Docker API negotiation unavailable; retaining default API version");
            Ok(versioned_client(client))
        }
    }
}

fn versioned_client(client: Docker) -> Docker {
    let version = client.client_version();
    // Bollard 0.21.1's URL join drops its version prefix for root-relative
    // endpoints. Enforce the selected version on the wire, including events,
    // so restricted socket proxies and older daemons see the intended API.
    client.with_request_modifier(move |mut request| {
        let uri = request.uri();
        let versioned = format!(
            "{}://{}/v{}.{}{}",
            uri.scheme_str().unwrap_or("http"),
            uri.authority().map_or("", |authority| authority.as_str()),
            version.major_version,
            version.minor_version,
            uri.path_and_query().map_or("/", |path| path.as_str())
        );
        *request.uri_mut() = versioned.parse().expect("valid versioned Docker URI");
        request
    })
}

async fn list_running_containers(client: &Docker) -> Result<Vec<ContainerSummary>, VaelwayError> {
    let mut filters = HashMap::new();
    filters.insert("status", vec!["running"]);
    let options = ListContainersOptionsBuilder::default()
        .all(false)
        .filters(&filters)
        .build();

    client
        .list_containers(Some(options))
        .await
        .map_err(|err| VaelwayError::Docker(format!("list_containers failed: {err}")))
}

fn is_relevant_container_event(event: &EventMessage) -> bool {
    if !matches!(event.typ, None | Some(EventMessageTypeEnum::CONTAINER)) {
        return false;
    }
    let Some(action) = event.action.as_deref() else {
        return false;
    };
    matches!(
        action,
        "start" | "stop" | "die" | "destroy" | "pause" | "unpause"
    ) || action.starts_with("health_status")
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicBool;

    use axum::Router;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::http::header::CONTENT_TYPE;
    use axum::response::{IntoResponse, Json};
    use axum::routing::get;
    use bollard::models::{
        ContainerSummaryNetworkSettings, ContainerSummaryStateEnum, EndpointSettings, EventActor,
        PortSummary, PortSummaryTypeEnum,
    };
    use tokio::net::TcpListener;
    use tokio::sync::broadcast;
    use vaelway_core::config::{TcpTlsMode, UpstreamProtocol};
    use vaelway_core::types::ConfigDuration;

    use super::*;

    #[derive(Clone)]
    struct MockDockerState {
        containers: Arc<RwLock<Vec<ContainerSummary>>>,
        events_tx: broadcast::Sender<EventMessage>,
        fail_list: Arc<AtomicBool>,
    }

    async fn mock_list_containers(
        State(state): State<MockDockerState>,
    ) -> axum::response::Response {
        if state.fail_list.load(Ordering::Relaxed) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"message": "daemon restarting"})),
            )
                .into_response();
        }
        let containers = state.containers.read().await.clone();
        Json(containers).into_response()
    }

    async fn mock_events(State(state): State<MockDockerState>) -> impl IntoResponse {
        let mut rx = state.events_tx.subscribe();
        let stream = async_stream_events(&mut rx);
        let body = Body::from_stream(stream);
        ([(CONTENT_TYPE, "application/json")], body)
    }

    fn async_stream_events(
        rx: &mut broadcast::Receiver<EventMessage>,
    ) -> impl futures_util::Stream<Item = Result<String, Infallible>> + Send + 'static {
        let rx = rx.resubscribe();
        futures_util::stream::unfold((), move |()| {
            let mut rx_inner = rx.resubscribe();
            async move {
                loop {
                    match rx_inner.recv().await {
                        Ok(ev) => {
                            let mut line = serde_json::to_string(&ev).expect("serialize event");
                            line.push('\n');
                            return Some((Ok::<_, Infallible>(line), ()));
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        })
    }

    async fn spawn_mock_docker_server(
        initial_containers: Vec<ContainerSummary>,
    ) -> (SocketAddr, MockDockerState, tokio::task::JoinHandle<()>) {
        let (events_tx, _) = broadcast::channel(32);
        let state = MockDockerState {
            containers: Arc::new(RwLock::new(initial_containers)),
            events_tx,
            fail_list: Arc::new(AtomicBool::new(false)),
        };

        let app = Router::new()
            .route("/containers/json", get(mock_list_containers))
            .route("/{version}/containers/json", get(mock_list_containers))
            .route("/events", get(mock_events))
            .route("/{version}/events", get(mock_events))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock docker listener");
        let addr = listener.local_addr().expect("mock docker local_addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (addr, state, handle)
    }

    fn make_container(
        id: &str,
        name: &str,
        labels: Vec<(&str, &str)>,
        ip: &str,
        private_port: u16,
    ) -> ContainerSummary {
        let label_map: HashMap<String, String> = labels
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut networks = HashMap::new();
        networks.insert(
            "bridge".to_owned(),
            EndpointSettings {
                ip_address: Some(ip.to_owned()),
                ..Default::default()
            },
        );
        ContainerSummary {
            id: Some(id.to_owned()),
            names: Some(vec![format!("/{name}")]),
            state: Some(ContainerSummaryStateEnum::RUNNING),
            labels: Some(label_map),
            ports: Some(vec![PortSummary {
                ip: None,
                private_port,
                public_port: None,
                typ: Some(PortSummaryTypeEnum::TCP),
            }]),
            network_settings: Some(ContainerSummaryNetworkSettings {
                networks: Some(networks),
            }),
            ..Default::default()
        }
    }

    fn make_api_slot_container(
        id: &str,
        name: &str,
        slot: &str,
        weight: &str,
        ip: &str,
    ) -> ContainerSummary {
        make_container(
            id,
            name,
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.slot", slot),
                ("vaelway.weight", weight),
                ("vaelway.protocol", "http1"),
                ("vaelway.hosts", "api.example.com"),
                ("vaelway.paths", "/api/{*rest}"),
            ],
            ip,
            8080,
        )
    }

    #[tokio::test]
    async fn api_version_negotiation_explicit_and_denied_version_fallback() {
        for (version, deny_version, expected) in [
            (Some("1.47"), false, "v1.47"),
            (Some("auto"), false, "v1.47"),
            (None, false, "v1.47"),
            (None, true, "v1.53"),
        ] {
            let container = make_container(
                "vault",
                "vault",
                vec![
                    ("vaelway.enable", "true"),
                    ("vaelway.service", "vault"),
                    ("vaelway.healthcheck.host", "vault.example.com"),
                    ("vaelway.preserve_host", "false"),
                    ("vaelway.upstream_host", "backend.example.com"),
                    ("vaelway.hosts", "vault.example.com"),
                ],
                "172.20.0.2",
                8787,
            );
            let calls = Arc::new(RwLock::new(Vec::new()));
            let seen = calls.clone();
            let app = Router::new().fallback(move |request: axum::extract::Request| {
                let seen = seen.clone();
                let container = container.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    seen.write().await.push(path.clone());
                    if path.ends_with("/version") {
                        if deny_version {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        return Json(serde_json::json!({"ApiVersion": "1.47"})).into_response();
                    }
                    assert_eq!(path, format!("/{expected}/containers/json"));
                    Json(vec![container]).into_response()
                }
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let provider = DockerConfigProvider::new(DockerProviderConfig {
                enabled: true,
                endpoint: format!("http://{address}"),
                api_version: version.map(str::to_owned),
                ..Default::default()
            });
            let client = connect_docker(
                &provider.config.endpoint,
                provider.config.api_version.as_deref(),
            )
            .await
            .unwrap();
            let selected = client.client_version();
            assert_eq!(
                format!("v{}.{}", selected.major_version, selected.minor_version),
                expected
            );
            let patch = provider.sync_once(&client).await.unwrap();
            let service = &patch.services["vault"];
            assert!(!service.preserve_host);
            assert_eq!(
                service.upstream_host.as_deref(),
                Some("backend.example.com")
            );
            assert_eq!(
                service.health_check.as_ref().unwrap().host.as_deref(),
                Some("vault.example.com")
            );
            assert_eq!(
                calls.read().await.len(),
                if version == Some("1.47") { 1 } else { 2 }
            );
            task.abort();
        }
    }

    #[tokio::test]
    async fn mock_docker_initial_load_and_live_watch_events() {
        let blue1 = make_api_slot_container("blue-1", "api-blue-1", "blue", "100", "172.20.0.2");
        let pg = make_container(
            "pg-1",
            "postgres",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "pg"),
                ("vaelway.tcp.mode", "postgres"),
                ("vaelway.tcp.listener", "pg_tls"),
                ("vaelway.tcp.sni", "db.example.com"),
            ],
            "172.20.0.10",
            5432,
        );

        let (addr, state, server_handle) = spawn_mock_docker_server(vec![blue1, pg]).await;
        let cfg = DockerProviderConfig {
            enabled: true,
            endpoint: format!("http://{addr}"),
            poll_fallback_interval: ConfigDuration::from_secs(60),
            ..DockerProviderConfig::default()
        };
        let provider = Arc::new(
            DockerConfigProvider::new(cfg)
                .with_reconnect_backoff(Duration::from_millis(20), Duration::from_millis(100)),
        );

        let initial_patch = provider.initial_load().await.expect("initial_load");
        let health = provider.health().await;
        assert!(health.healthy && !health.degraded);
        assert_eq!(
            initial_patch.services["api"].protocol,
            UpstreamProtocol::Http1
        );
        assert_eq!(initial_patch.services["api"].slots["blue"].weight, 100);
        assert_eq!(
            initial_patch.services["api"].slots["blue"].upstreams[0].address,
            "172.20.0.2:8080"
        );
        assert!(!initial_patch.services["api"].slots.contains_key("green"));
        assert_eq!(initial_patch.routes["api"].hosts, vec!["api.example.com"]);
        assert_eq!(initial_patch.tcp_services["pg"].mode, TcpTlsMode::Postgres);
        assert_eq!(
            initial_patch.tcp_services["pg"].upstreams[0].address,
            "172.20.0.10:5432"
        );

        let (tx, mut rx) = mpsc::channel(16);
        let watch_provider = Arc::clone(&provider);
        let watch_handle = tokio::spawn(async move { watch_provider.watch(tx).await });

        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "unchanged initial watch sync must not emit duplicate ConfigPatch"
        );

        // Emit an unrelated event (image pull) -> no patch emitted.
        let _ = state.events_tx.send(EventMessage {
            typ: Some(EventMessageTypeEnum::IMAGE),
            action: Some("pull".to_owned()),
            ..Default::default()
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(80), rx.recv())
                .await
                .is_err()
        );

        // Start a green container and emit a `start` event -> updated ConfigPatch arrives!
        let green1 = make_api_slot_container("green-1", "api-green-1", "green", "0", "172.20.0.3");
        state.containers.write().await.push(green1);
        let _ = state.events_tx.send(EventMessage {
            typ: Some(EventMessageTypeEnum::CONTAINER),
            action: Some("start".to_owned()),
            actor: Some(EventActor {
                id: Some("green-1".to_owned()),
                attributes: None,
            }),
            ..Default::default()
        });

        let updated = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out waiting for live ConfigPatch")
            .expect("channel open");

        let updated_api = &updated.services["api"];
        assert_eq!(updated_api.slots["blue"].upstreams.len(), 1);
        assert_eq!(updated_api.slots["green"].weight, 0);
        assert_eq!(
            updated_api.slots["green"].upstreams[0].address,
            "172.20.0.3:8080"
        );

        // 5. Clean shutdown stops the watch loop.
        provider.shutdown().await.expect("shutdown");
        tokio::time::timeout(Duration::from_secs(2), watch_handle)
            .await
            .expect("watch did not exit after shutdown")
            .expect("watch task panicked")
            .expect("watch returned error");
        server_handle.abort();
    }

    #[tokio::test]
    async fn graceful_degradation_on_unreachable_unix_and_http_endpoints() {
        let unix_cfg = DockerProviderConfig {
            enabled: true,
            endpoint: "unix:///tmp/vaelway-nonexistent-docker-sock-99999.sock".to_owned(),
            ..DockerProviderConfig::default()
        };
        let unix_provider = DockerConfigProvider::new(unix_cfg);
        let patch = unix_provider
            .initial_load()
            .await
            .expect("unix initial_load must degrade gracefully");
        assert!(patch.services.is_empty());
        assert!(patch.routes.is_empty());
        assert!(patch.tcp_services.is_empty());
        let unix_health = unix_provider.health().await;
        assert!(!unix_health.healthy);
        assert!(unix_health.degraded);
        assert!(unix_health.message.is_some());

        // Bind then drop a local TCP listener to get a guaranteed refused port.
        let temp_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let closed_addr = temp_listener.local_addr().expect("local_addr");
        drop(temp_listener);

        let http_cfg = DockerProviderConfig {
            enabled: true,
            endpoint: format!("http://{closed_addr}"),
            ..DockerProviderConfig::default()
        };
        let http_provider = Arc::new(
            DockerConfigProvider::new(http_cfg)
                .with_reconnect_backoff(Duration::from_millis(15), Duration::from_millis(50)),
        );
        let http_patch = http_provider
            .initial_load()
            .await
            .expect("http initial_load must degrade gracefully");
        assert!(http_patch.services.is_empty());
        let http_health = http_provider.health().await;
        assert!(!http_health.healthy);
        assert!(http_health.degraded);
        assert!(http_health.message.is_some());

        // watch() retries in degraded mode and exits immediately on shutdown().
        let (tx, _rx) = mpsc::channel(4);
        let watch_provider = Arc::clone(&http_provider);
        let watch_handle = tokio::spawn(async move { watch_provider.watch(tx).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        http_provider.shutdown().await.expect("shutdown");
        tokio::time::timeout(Duration::from_secs(2), watch_handle)
            .await
            .expect("degraded watch did not exit on shutdown")
            .expect("watch task panicked")
            .expect("watch returned error");
    }

    #[tokio::test]
    async fn watch_recovers_with_backoff_and_reconciles_via_fallback_poll() {
        let c1 = make_container(
            "c1",
            "api-1",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.host", "api.example.com"),
            ],
            "172.21.0.2",
            8080,
        );
        let (addr, state, server_handle) = spawn_mock_docker_server(vec![c1]).await;
        state.fail_list.store(true, Ordering::Relaxed);

        let cfg = DockerProviderConfig {
            enabled: true,
            endpoint: format!("http://{addr}"),
            poll_fallback_interval: ConfigDuration::from_millis(60),
            ..DockerProviderConfig::default()
        };
        let provider = Arc::new(
            DockerConfigProvider::new(cfg)
                .with_reconnect_backoff(Duration::from_millis(20), Duration::from_millis(60)),
        );

        let initial = provider
            .initial_load()
            .await
            .expect("degraded initial_load");
        assert!(initial.services.is_empty());
        assert!(provider.health().await.degraded);

        let (tx, mut rx) = mpsc::channel(16);
        let watch_provider = Arc::clone(&provider);
        let watch_handle = tokio::spawn(async move { watch_provider.watch(tx).await });

        // Keep failing briefly so backoff runs, then recover Docker daemon.
        tokio::time::sleep(Duration::from_millis(50)).await;
        state.fail_list.store(false, Ordering::Relaxed);

        let recovered_patch = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out waiting for recovered patch")
            .expect("channel open");
        assert_eq!(
            recovered_patch.services["api"].slots["default"]
                .upstreams
                .len(),
            1
        );
        let h = provider.health().await;
        assert!(h.healthy);
        assert!(!h.degraded);

        // Add second replica WITHOUT emitting an event -> poll_fallback_interval catches it.
        let c2 = make_container(
            "c2",
            "api-2",
            vec![
                ("vaelway.enable", "true"),
                ("vaelway.service", "api"),
                ("vaelway.host", "api.example.com"),
            ],
            "172.21.0.3",
            8080,
        );
        state.containers.write().await.push(c2);

        let polled_patch = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out waiting for fallback poll patch")
            .expect("channel open");
        assert_eq!(
            polled_patch.services["api"].slots["default"]
                .upstreams
                .len(),
            2
        );

        provider.shutdown().await.expect("shutdown");
        tokio::time::timeout(Duration::from_secs(2), watch_handle)
            .await
            .expect("watch exit")
            .expect("watch join")
            .expect("watch ok");
        server_handle.abort();
    }
}
