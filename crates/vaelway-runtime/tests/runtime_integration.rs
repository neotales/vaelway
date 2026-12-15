//! Real loopback control/data-plane integration; no external Docker/ACME services.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::Client;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::task::JoinHandle;
use vaelway_core::VaelwayError;
use vaelway_core::config::{
    AutoRollbackConfig, CertStoreConfig, HttpRouteConfig, IpFilterConfig, IpListConfig,
    ListenerConfig, ListenerProtocol, ServiceConfig, SlotConfig, StaticCertEntry, TcpServiceConfig,
    UpstreamConfig, VaelwayConfig,
};
use vaelway_core::traits::{
    CertificateStore, ConfigPatch, ConfigProvider, ProviderHealth, RevisionKind,
};
use vaelway_core::types::{ConfigByteSize, ConfigDuration, SecretString};
use vaelway_runtime::{RunningVaelway, RuntimeOptions, VaelwayRuntime};
use vaelway_tls::{DevCa, MemoryCertificateStore};

const TOKEN: &str = "runtime-test-bearer";

struct Server {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(router: Router) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Server { addr, task }
}

async fn backend(body: &'static str, status: StatusCode) -> Server {
    serve(Router::new().fallback(get(move || async move { (status, body) }))).await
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
    cfg.listeners.insert(
        "http".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    );
    cfg.services.insert(
        "api".into(),
        ServiceConfig {
            slots: std::collections::BTreeMap::from([
                (
                    "blue".into(),
                    SlotConfig {
                        weight: 100,
                        upstreams: vec![upstream(addr)],
                    },
                ),
                (
                    "green".into(),
                    SlotConfig {
                        weight: 0,
                        upstreams: vec![upstream(addr)],
                    },
                ),
            ]),
            ..Default::default()
        },
    );
    cfg.routes
        .insert("api".into(), HttpRouteConfig::for_service("api"));
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin.bearer_tokens.push(SecretString::new(TOKEN));
    cfg
}

fn options(cfg: VaelwayConfig) -> RuntimeOptions {
    RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    }
}

fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

fn proxy(running: &RunningVaelway) -> String {
    format!("http://{}", running.listeners()[0].bind)
}
fn admin(running: &RunningVaelway) -> String {
    format!("http://{}", running.admin_addr().unwrap())
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if check().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition did not converge");
}

async fn post(client: &Client, base: &str, path: &str, body: Value) -> Value {
    let response = client
        .post(format!("{base}{path}"))
        .bearer_auth(TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert!(status.is_success(), "{status}: {body}");
    serde_json::from_str(&body).unwrap()
}

async fn audit(client: &Client, base: &str) -> Value {
    client
        .get(format!("{base}/api/v1/audit"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn ucl(cfg: &VaelwayConfig, header: &str) -> String {
    format!(
        r#"
        state_dir = "{}";
        tls {{ store {{ type = memory; }} }}
        listeners "http" {{ bind = "127.0.0.1:0"; protocol = http; }}
        services "api" {{
            slots "blue" {{ weight = 100; upstreams = [{{ address = "{}"; }}]; }}
            slots "green" {{ weight = 0; upstreams = [{{ address = "{}"; }}]; }}
        }}
        routes "api" {{
            service = api;
            response_headers {{ set {{ x-reload = "{}"; }} }}
        }}
        admin {{ enabled = true; bind = "127.0.0.1:0"; bearer_tokens = ["{TOKEN}"]; }}
        dashboard {{ enabled = true; }}
    "#,
        cfg.state_dir.display(),
        cfg.services["api"].slots["blue"].upstreams[0].address,
        cfg.services["api"].slots["green"].upstreams[0].address,
        header
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Keep the end-to-end transaction sequence together.
async fn file_ucl_hot_reload_http_admin_config_rollback_and_audit() {
    let a = backend("blue", StatusCode::OK).await;
    let b = backend("alternate", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let cfg = config(&dir, a.addr);
    let path = dir.path().join("vaelway.ucl");
    tokio::fs::write(&path, ucl(&cfg, "initial")).await.unwrap();
    let running = VaelwayRuntime::start(RuntimeOptions {
        config_path: Some(path.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let client = client();
    let proxy = proxy(&running);
    let admin = admin(&running);
    let response = client.get(&proxy).send().await.unwrap();
    assert_eq!(response.headers()["x-reload"], "initial");
    assert_eq!(response.text().await.unwrap(), "blue");
    assert_eq!(
        client
            .get(format!("{admin}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{admin}/api/v1/config"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let metrics = client
        .get(format!("{admin}/metrics"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("vaelway_config_reloads_total"));
    let ui = client.get(format!("{admin}/ui/")).send().await.unwrap();
    assert_eq!(ui.status(), StatusCode::OK);
    assert!(
        ui.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );

    // Allow the file provider to establish its initial filesystem baseline.
    tokio::time::sleep(Duration::from_millis(100)).await;
    tokio::fs::write(&path, ucl(&cfg, "reloaded"))
        .await
        .unwrap();
    until(|| async {
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .headers()
            .get("x-reload")
            .is_some_and(|h| h == "reloaded")
    })
    .await;
    let before_apply = running.deployments().ledger().latest_revision_id().unwrap();
    let mut changed = running.runtime_control().current_config().await;
    changed
        .services
        .get_mut("api")
        .unwrap()
        .slots
        .get_mut("blue")
        .unwrap()
        .upstreams = vec![upstream(b.addr)];
    let mut payload = serde_json::to_value(&changed).unwrap();
    payload["admin"]["bearer_tokens"] = json!([TOKEN]);
    let response = client
        .put(format!("{admin}/api/v1/config"))
        .bearer_auth(TOKEN)
        .json(&payload)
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
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "alternate"
    );
    post(
        &client,
        &admin,
        &format!("/api/v1/revisions/{before_apply}/rollback"),
        json!({"reason":"integration rollback"}),
    )
    .await;
    assert_eq!(
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "blue"
    );
    let events = audit(&client, &admin).await;
    assert_eq!(events["chain_valid"], true);
    assert!(events["records"].as_array().unwrap().len() >= 2);

    // Invalid source edits never disrupt the last good traffic snapshot and are observable.
    let revision = running.deployments().ledger().latest_revision_id();
    tokio::fs::write(&path, "version = \"unterminated")
        .await
        .unwrap();
    until(|| async {
        running
            .runtime_control()
            .provider_health()
            .await
            .iter()
            .any(|h| h.name == "file" && !h.healthy && h.degraded)
    })
    .await;
    assert!(
        running
            .runtime_control()
            .trigger_reload("test")
            .await
            .is_err()
    );
    assert_eq!(
        running.deployments().ledger().latest_revision_id(),
        revision
    );
    assert_eq!(
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "blue"
    );
    assert!(
        running
            .metrics()
            .render()
            .contains("vaelway_config_reload_errors_total")
    );
    let addresses = [running.listeners()[0].bind, running.admin_addr().unwrap()];
    running.shutdown().await.unwrap();
    for addr in addresses {
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }
}

#[tokio::test]
async fn blue_green_stage_promote_auto_rollback_flips_live_traffic() {
    let a = backend("blue", StatusCode::OK).await;
    let b = backend("green-failed", StatusCode::INTERNAL_SERVER_ERROR).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, a.addr);
    cfg.services.get_mut("api").unwrap().auto_rollback = Some(AutoRollbackConfig {
        enabled: true,
        eval_interval: ConfigDuration::from_millis(100),
        consecutive_failures: 3,
        min_requests: 100,
        ..Default::default()
    });
    let running = VaelwayRuntime::start(options(cfg)).await.unwrap();
    let client = client();
    let proxy = proxy(&running);
    let admin = admin(&running);
    post(&client, &admin, "/api/v1/deployments/api/stage", json!({
        "slot":"green", "upstreams":[{"address":b.addr.to_string()}], "reason":"stage failing release"
    })).await;
    until(|| async {
        running.runtime_control().current_config().await.services["api"].slots["green"].upstreams[0]
            .address
            == b.addr.to_string()
    })
    .await;
    // Config snapshot generations must not become deployment telemetry generations.
    running
        .runtime_control()
        .trigger_reload("test")
        .await
        .unwrap();
    post(
        &client,
        &admin,
        "/api/v1/deployments/api/promote",
        json!({"slot":"green","force":true}),
    )
    .await;
    until(|| async {
        running.runtime_control().current_config().await.services["api"].slots["green"].weight
            == 100
    })
    .await;
    running
        .runtime_control()
        .trigger_reload("test")
        .await
        .unwrap();
    for _ in 0..4 {
        let response = client.get(&proxy).send().await.unwrap();
        assert!(
            response.status() == StatusCode::INTERNAL_SERVER_ERROR
                || response.status() == StatusCode::OK
        );
        let _ = response.bytes().await.unwrap();
    }
    until(|| async {
        running.runtime_control().current_config().await.services["api"].slots["blue"].weight == 100
    })
    .await;
    assert_eq!(
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "blue"
    );
    assert!(
        running
            .deployments()
            .ledger()
            .list_revisions(None, None)
            .iter()
            .any(|r| r.kind == RevisionKind::AutoRollback)
    );
    until(|| async {
        audit(&client, &admin).await["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "deploy.auto_rollback")
    })
    .await;
    assert_eq!(audit(&client, &admin).await["chain_valid"], true);
    running.shutdown().await.unwrap();
}

#[derive(Clone)]
struct Docker {
    containers: Arc<Mutex<Value>>,
    event: Arc<Notify>,
    connected: Arc<AtomicBool>,
}

async fn docker_list(State(state): State<Docker>) -> Json<Value> {
    Json(state.containers.lock().await.clone())
}

async fn docker_events(State(state): State<Docker>) -> &'static str {
    state.connected.store(true, Ordering::Release);
    state.event.notified().await;
    "{\"Type\":\"container\",\"Action\":\"start\",\"Actor\":{\"ID\":\"green\"}}\n"
}

fn container(slot: &str, weight: u8, addr: SocketAddr) -> Value {
    json!({
        "Id":slot, "Names":[format!("/api-{slot}")], "State":"running",
        "Labels":{
            "vaelway.enable":"true", "vaelway.service":"api", "vaelway.slot":slot,
            "vaelway.weight":weight.to_string(), "vaelway.port":addr.port().to_string(),
            "vaelway.host":"api.local", "vaelway.acme":"true"
        },
        "Ports":[{"PrivatePort":addr.port(),"Type":"tcp"}],
        "NetworkSettings":{"Networks":{"bridge":{"IPAddress":"127.0.0.1"}}}
    })
}

#[tokio::test]
async fn docker_event_preserves_authoritative_promoted_weights_and_updates_endpoints() {
    let a = backend("blue-container", StatusCode::OK).await;
    let b = backend("green-container", StatusCode::OK).await;
    let c = backend("green-replacement", StatusCode::OK).await;
    let state = Docker {
        containers: Arc::new(Mutex::new(json!([
            container("blue", 100, a.addr),
            container("green", 0, b.addr)
        ]))),
        event: Arc::new(Notify::new()),
        connected: Arc::new(AtomicBool::new(false)),
    };
    let docker = serve(
        Router::new()
            .route("/containers/json", get(docker_list))
            .route("/{version}/containers/json", get(docker_list))
            .route("/events", get(docker_events))
            .route("/{version}/events", get(docker_events))
            .with_state(state.clone()),
    )
    .await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, a.addr);
    cfg.services.clear();
    cfg.routes.clear();
    cfg.docker.enabled = true;
    cfg.docker.endpoint = format!("http://{}", docker.addr);
    cfg.docker.poll_fallback_interval = ConfigDuration::from_secs(60);
    let running = VaelwayRuntime::start(options(cfg)).await.unwrap();
    let client = client();
    let proxy = proxy(&running);
    let admin = admin(&running);
    let request = || client.get(&proxy).header("host", "api.local");
    assert_eq!(
        request().send().await.unwrap().text().await.unwrap(),
        "blue-container"
    );
    assert_eq!(
        running
            .runtime_control()
            .current_config()
            .await
            .acme
            .domains,
        ["api.local"]
    );
    assert!(
        running
            .runtime_control()
            .provider_health()
            .await
            .iter()
            .any(|h| h.name == "docker" && h.healthy)
    );
    post(
        &client,
        &admin,
        "/api/v1/deployments/api/promote",
        json!({"slot":"green","force":true}),
    )
    .await;
    until(|| async { request().send().await.unwrap().text().await.unwrap() == "green-container" })
        .await;
    until(|| async { state.connected.load(Ordering::Acquire) }).await;
    *state.containers.lock().await = json!([
        container("blue", 100, a.addr),
        container("green", 0, c.addr)
    ]);
    state.event.notify_one();
    until(|| async {
        request().send().await.unwrap().text().await.unwrap() == "green-replacement"
    })
    .await;
    let active = running.runtime_control().current_config().await;
    assert_eq!(active.services["api"].slots["green"].weight, 100);
    assert_eq!(active.services["api"].slots["blue"].weight, 0);
    running.shutdown().await.unwrap();
}

struct InjectedProvider {
    tx: Mutex<Option<mpsc::Sender<ConfigPatch>>>,
    ready: Notify,
    shutdown: watch::Sender<bool>,
}

impl InjectedProvider {
    fn new() -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            tx: Mutex::new(None),
            ready: Notify::new(),
            shutdown,
        }
    }
    async fn send(&self, patch: ConfigPatch) {
        until(|| async { self.tx.lock().await.is_some() }).await;
        self.tx
            .lock()
            .await
            .as_ref()
            .unwrap()
            .send(patch)
            .await
            .unwrap();
    }
}

#[async_trait::async_trait]
impl ConfigProvider for InjectedProvider {
    fn name(&self) -> &'static str {
        "mock"
    }
    async fn initial_load(&self) -> Result<ConfigPatch, VaelwayError> {
        Ok(ConfigPatch::empty("mock", 250))
    }
    async fn watch(&self, tx: mpsc::Sender<ConfigPatch>) -> Result<(), VaelwayError> {
        let mut stop = self.shutdown.subscribe();
        *self.tx.lock().await = Some(tx);
        self.ready.notify_waiters();
        if !*stop.borrow() {
            let _ = stop.changed().await;
        }
        Ok(())
    }
    async fn health(&self) -> ProviderHealth {
        ProviderHealth {
            name: "mock".into(),
            healthy: true,
            degraded: false,
            message: None,
            last_sync: None,
        }
    }
    async fn shutdown(&self) -> Result<(), VaelwayError> {
        self.shutdown.send_replace(true);
        Ok(())
    }
}

#[tokio::test]
async fn invalid_provider_patch_keeps_snapshot_then_recovers_and_admin_override_wins() {
    let a = backend("blue", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let provider = Arc::new(InjectedProvider::new());
    let mut opts = options(config(&dir, a.addr));
    opts.extra_providers.push(provider.clone());
    let running = VaelwayRuntime::start(opts).await.unwrap();
    let client = client();
    let proxy = proxy(&running);
    let original = running.deployments().ledger().latest_revision_id();
    let mut invalid = ConfigPatch::empty("mock", 250);
    invalid
        .routes
        .insert("bad".into(), HttpRouteConfig::for_service("does-not-exist"));
    provider.send(invalid).await;
    until(|| async {
        running
            .runtime_control()
            .provider_health()
            .await
            .iter()
            .any(|h| !h.healthy && h.degraded)
    })
    .await;
    assert_eq!(
        running.deployments().ledger().latest_revision_id(),
        original
    );
    assert_eq!(
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "blue"
    );
    let mut valid = ConfigPatch::empty("mock", 250);
    valid.fragment = json!({"routes":{"api":{"response_headers":{"set":{"x-source":"provider"}}}}});
    provider.send(valid).await;
    until(|| async {
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .headers()
            .get("x-source")
            .is_some_and(|h| h == "provider")
    })
    .await;
    assert!(running.runtime_control().provider_health().await[0].healthy);
    let mut admin_cfg = running.runtime_control().current_config().await;
    admin_cfg
        .routes
        .get_mut("api")
        .unwrap()
        .response_headers
        .set
        .insert("x-source".into(), "admin".into());
    running
        .runtime_control()
        .apply_config_patch("test", "override", admin_cfg)
        .await
        .unwrap();
    provider.send(ConfigPatch::empty("mock", 250)).await;
    running
        .runtime_control()
        .trigger_reload("test")
        .await
        .unwrap();
    assert_eq!(
        client.get(&proxy).send().await.unwrap().headers()["x-source"],
        "admin"
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn wildcard_certificate_and_no_sni_fallback_coexist() {
    let backend = backend("tls", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, backend.addr);
    cfg.admin.enabled = false;
    cfg.docker.enabled = false;
    cfg.tls.fallback_self_signed = true;
    cfg.listeners.insert(
        "https".into(),
        ListenerConfig {
            bind: "127.0.0.2:0".parse().unwrap(),
            protocol: ListenerProtocol::Https,
            tls: true,
            ..Default::default()
        },
    );
    let store = Arc::new(MemoryCertificateStore::new());
    let cert = DevCa::generate_self_signed(&["*.example.test".into()], 7).unwrap();
    let pem = cert.cert_chain_pem.clone();
    store.put(cert).await.unwrap();
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        cert_store: Some(store),
        init_global_logging: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let addr = running
        .listeners()
        .iter()
        .find(|l| l.name == "https")
        .unwrap()
        .bind;
    let wildcard = Client::builder()
        .no_proxy()
        .resolve("pg.example.test", addr)
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    assert_eq!(
        wildcard
            .get(format!("https://pg.example.test:{}", addr.port()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let no_sni = Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    assert_eq!(
        no_sni
            .get(format!("https://{addr}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn embedded_runtime_with_injected_cert_store() {
    let backend = backend("embedded", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, backend.addr);
    cfg.admin.enabled = false;
    cfg.docker.enabled = false;
    let cert_dir = dir.path().join("unused-certs");
    cfg.tls.store = CertStoreConfig::File {
        dir: cert_dir.clone(),
        age_encrypt: false,
        age_recipient: None,
        age_identity_file: None,
    };
    cfg.listeners.insert(
        "https".into(),
        ListenerConfig {
            bind: "127.0.0.2:0".parse().unwrap(),
            protocol: ListenerProtocol::Https,
            tls: true,
            ..Default::default()
        },
    );
    let store = Arc::new(MemoryCertificateStore::new());
    let cert = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let pem = cert.cert_chain_pem.clone();
    store.put(cert).await.unwrap();
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        cert_store: Some(store.clone()),
        init_global_logging: false,
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(Arc::ptr_eq(
        &running.cert_store(),
        &(store as Arc<dyn CertificateStore>)
    ));
    assert!(!cert_dir.exists());
    let http = running
        .listeners()
        .iter()
        .find(|l| l.name == "http")
        .unwrap()
        .bind;
    let https = running
        .listeners()
        .iter()
        .find(|l| l.name == "https")
        .unwrap()
        .bind;
    assert_eq!(
        client()
            .get(format!("http://{http}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "embedded"
    );
    let secure = Client::builder()
        .no_proxy()
        .resolve("localhost", https)
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    assert_eq!(
        secure
            .get(format!("https://localhost:{}", https.port()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "embedded"
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn https_fallback_tcp_and_failed_admin_bind_cleanup() {
    let a = backend("tls-blue", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, a.addr);
    cfg.admin.enabled = false;
    cfg.listeners.get_mut("http").unwrap().protocol = ListenerProtocol::Https;
    cfg.listeners.get_mut("http").unwrap().tls = true;
    cfg.tls.fallback_self_signed = true;
    let running = VaelwayRuntime::start(options(cfg)).await.unwrap();
    let client = Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    assert_eq!(
        client
            .get(format!("https://{}", running.listeners()[0].bind))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "tls-blue"
    );
    running.shutdown().await.unwrap();

    let mut cfg = config(&dir, a.addr);
    cfg.listeners.get_mut("http").unwrap().protocol = ListenerProtocol::Tcp;
    cfg.routes.clear();
    cfg.tcp_services.insert(
        "raw".into(),
        TcpServiceConfig {
            listener: "http".into(),
            require_tls: false,
            upstreams: vec![upstream(a.addr)],
            ..Default::default()
        },
    );
    let running = VaelwayRuntime::start(options(cfg)).await.unwrap();
    assert_eq!(
        client
            .get(proxy(&running))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "tls-blue"
    );
    running.shutdown().await.unwrap();

    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = free.local_addr().unwrap();
    drop(free);
    let mut cfg = config(&dir, a.addr);
    cfg.listeners.get_mut("http").unwrap().bind = proxy_addr;
    cfg.admin.bind = occupied.local_addr().unwrap();
    assert!(VaelwayRuntime::start(options(cfg)).await.is_err());
    assert!(
        TcpListener::bind(proxy_addr).await.is_ok(),
        "startup failure leaked proxy socket"
    );
}

#[tokio::test]
async fn static_certificate_reload_and_store_sync_keep_both_sources_live() {
    let backend = backend("secure", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, backend.addr);
    cfg.admin.enabled = false;
    let listener = cfg.listeners.get_mut("http").unwrap();
    listener.protocol = ListenerProtocol::Https;
    listener.tls = true;
    let first = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let second = DevCa::generate_self_signed(&["localhost".into()], 7).unwrap();
    let cert_path = dir.path().join("static.crt.pem");
    let key_path = dir.path().join("static.key.pem");
    tokio::fs::write(&cert_path, &first.cert_chain_pem)
        .await
        .unwrap();
    tokio::fs::write(&key_path, first.private_key_pem.as_bytes())
        .await
        .unwrap();
    cfg.tls.static_certs.push(StaticCertEntry {
        domains: vec!["localhost".into()],
        cert_pem: cert_path.clone(),
        key_pem: key_path.clone(),
    });
    let running = VaelwayRuntime::start(options(cfg)).await.unwrap();
    let url = format!("https://localhost:{}", running.listeners()[0].bind.port());
    let trusted = |pem: &str| {
        Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .resolve("localhost", running.listeners()[0].bind)
            .timeout(Duration::from_secs(2))
            .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
            .build()
            .unwrap()
    };
    assert!(
        trusted(&first.cert_chain_pem)
            .get(&url)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    tokio::fs::write(cert_path, &second.cert_chain_pem)
        .await
        .unwrap();
    tokio::fs::write(key_path, second.private_key_pem.as_bytes())
        .await
        .unwrap();
    running
        .runtime_control()
        .trigger_reload("test")
        .await
        .unwrap();
    assert!(
        trusted(&second.cert_chain_pem)
            .get(&url)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(
        trusted(&first.cert_chain_pem)
            .get(&url)
            .send()
            .await
            .is_err()
    );
    let other = DevCa::generate_self_signed(&["other.local".into()], 7).unwrap();
    let client = Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(2))
        .resolve("other.local", running.listeners()[0].bind)
        .add_root_certificate(
            reqwest::Certificate::from_pem(other.cert_chain_pem.as_bytes()).unwrap(),
        )
        .build()
        .unwrap();
    let other_url = format!(
        "https://other.local:{}/",
        running.listeners()[0].bind.port()
    );
    running.cert_store().put(other).await.unwrap();
    until(|| async { client.get(&other_url).send().await.is_ok() }).await;
    running.cert_store().delete("other.local").await.unwrap();
    until(|| async { client.get(&other_url).send().await.is_err() }).await;
    assert!(
        trusted(&second.cert_chain_pem)
            .get(&url)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Exercise the entire deployment/reload transaction in order.
async fn staged_endpoints_and_promoted_weights_survive_file_membership_changes() {
    let a = backend("blue", StatusCode::OK).await;
    let b = backend("staged-green", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let cfg = config(&dir, a.addr);
    let path = dir.path().join("vaelway.ucl");
    tokio::fs::write(&path, ucl(&cfg, "initial")).await.unwrap();
    let running = VaelwayRuntime::start(RuntimeOptions {
        config_path: Some(path.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let client = client();
    let proxy = proxy(&running);
    let admin = admin(&running);
    post(
        &client,
        &admin,
        "/api/v1/deployments/api/stage",
        json!({
            "slot":"green", "upstreams":[{"address":b.addr.to_string()}]
        }),
    )
    .await;
    until(|| async {
        running.runtime_control().current_config().await.services["api"].slots["green"].upstreams[0]
            .address
            == b.addr.to_string()
    })
    .await;
    post(
        &client,
        &admin,
        "/api/v1/deployments/api/promote",
        json!({"slot":"green","force":true}),
    )
    .await;
    until(|| async {
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            == "staged-green"
    })
    .await;
    // Remove the active slot from the file. API-staged endpoints and operator weights win.
    let edited = ucl(&cfg, "membership-change")
        .lines()
        .filter(|line| !line.trim_start().starts_with("slots \"green\""))
        .collect::<Vec<_>>()
        .join("\n");
    tokio::fs::write(path, edited).await.unwrap();
    running
        .runtime_control()
        .trigger_reload("test")
        .await
        .unwrap();
    let current = running.runtime_control().current_config().await;
    assert_eq!(current.services["api"].slots["green"].weight, 100);
    assert_eq!(
        current.services["api"].slots["green"].upstreams[0].address,
        b.addr.to_string()
    );
    assert_eq!(
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "staged-green"
    );
    post(
        &client,
        &admin,
        "/api/v1/deployments/api/shift",
        json!({"weights":{"blue":50,"green":50},"force":true}),
    )
    .await;
    until(|| async {
        running.runtime_control().current_config().await.services["api"].slots["blue"].weight == 50
    })
    .await;
    post(
        &client,
        &admin,
        "/api/v1/deployments/api/rollback",
        json!({}),
    )
    .await;
    until(|| async {
        running.runtime_control().current_config().await.services["api"].slots["green"].weight
            == 100
    })
    .await;
    let mut invalid = current;
    invalid.listeners.get_mut("http").unwrap().bind = "127.0.0.1:12345".parse().unwrap();
    assert!(
        running
            .runtime_control()
            .apply_config_patch("test", "must restart", invalid)
            .await
            .is_err()
    );
    assert_eq!(
        client
            .get(&proxy)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "staged-green"
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn immediate_shutdown_stops_file_watchers_without_startup_races() {
    let a = backend("blue", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let cfg = config(&dir, a.addr);
    let path = dir.path().join("vaelway.ucl");
    tokio::fs::write(&path, ucl(&cfg, "initial")).await.unwrap();
    for _ in 0..3 {
        let running = VaelwayRuntime::start(RuntimeOptions {
            config_path: Some(path.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), running.shutdown())
            .await
            .unwrap()
            .unwrap();
    }
}

async fn mock_feed_server(mode: Arc<std::sync::atomic::AtomicU8>) -> Server {
    serve(Router::new().route(
        "/feed.txt",
        get(move |headers: HeaderMap| {
            let mode = mode.clone();
            async move {
                match mode.load(Ordering::Relaxed) {
                    0 => (
                        StatusCode::OK,
                        [(header::ETAG, "\"v1\"")],
                        "198.51.100.10/32\n",
                    )
                        .into_response(),
                    1 => {
                        if headers
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            == Some("\"v1\"")
                        {
                            (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"v1\"")], "")
                                .into_response()
                        } else {
                            (StatusCode::BAD_REQUEST, "missing if-none-match").into_response()
                        }
                    }
                    2 => (StatusCode::INTERNAL_SERVER_ERROR, "upstream error").into_response(),
                    _ => (StatusCode::OK, "<html>captive portal</html>").into_response(),
                }
            }
        }),
    ))
    .await
}

#[tokio::test]
async fn ip_lists_http_pull_etag_304_lkg_retention_and_restart() {
    let a = backend("ok", StatusCode::OK).await;
    let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let feed_server = mock_feed_server(mode.clone()).await;

    let dir = TempDir::new().unwrap();
    let mut cfg = config(&dir, a.addr);
    cfg.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    cfg.security.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["feed".into()],
        ..Default::default()
    });
    cfg.security.ip_filter_use_forwarded_ip = true;
    cfg.ip_lists.insert(
        "feed".into(),
        IpListConfig::Http {
            url: format!("http://{}/feed.txt", feed_server.addr),
            interval: ConfigDuration::from_secs(3600),
            timeout: ConfigDuration::from_secs(5),
            headers: std::collections::BTreeMap::new(),
            allow_insecure_http: true,
            allow_private_ips: true,
            max_bytes: ConfigByteSize::from_bytes(1024 * 1024),
            max_entries: 1000,
            min_entries: 1,
            max_stale: ConfigDuration::from_secs(3600),
            allow_catch_all: false,
        },
    );

    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let http = client();
    let proxy_url = proxy(&running);
    let admin_url = admin(&running);

    until(|| async {
        http.get(&proxy_url)
            .header("x-forwarded-for", "198.51.100.10")
            .send()
            .await
            .is_ok_and(|res| res.status() == StatusCode::FORBIDDEN)
    })
    .await;
    assert_eq!(
        http.get(&proxy_url)
            .header("x-forwarded-for", "198.51.100.11")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    for (next_mode, expect_err) in [(1_u8, false), (2_u8, true), (3_u8, true)] {
        mode.store(next_mode, Ordering::Relaxed);
        let status: Value = http
            .post(format!("{admin_url}/api/v1/ip-lists/feed/refresh"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["entries"], 1);
        assert_eq!(status["etag"], "\"v1\"");
        assert_eq!(status["last_error"].is_string(), expect_err);
        if !expect_err {
            assert_eq!(status["stale"], false);
        }
    }

    running.shutdown().await.unwrap();

    // Restart while remote feed is returning 500: LKG disk cache must protect immediately.
    mode.store(2, Ordering::Relaxed);
    let restarted = VaelwayRuntime::start(options(cfg)).await.unwrap();
    assert_eq!(
        http.get(proxy(&restarted))
            .header("x-forwarded-for", "198.51.100.10")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn ip_lists_file_hot_reload_keeps_lkg_on_error() {
    let a = backend("ok", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let list_file = dir.path().join("block.txt");
    tokio::fs::write(&list_file, "198.51.100.1/32\n")
        .await
        .unwrap();

    let mut cfg = config(&dir, a.addr);
    cfg.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    cfg.security.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["file_feed".into()],
        ..Default::default()
    });
    cfg.security.ip_filter_use_forwarded_ip = true;
    cfg.ip_lists.insert(
        "file_feed".into(),
        IpListConfig::File {
            path: list_file.clone(),
            poll_interval: ConfigDuration::from_secs(1),
            max_entries: 1000,
            min_entries: 1,
            allow_catch_all: false,
        },
    );

    let running = VaelwayRuntime::start(options(cfg)).await.unwrap();
    let http = client();
    let proxy_url = proxy(&running);
    let admin_url = admin(&running);

    assert_eq!(
        http.get(&proxy_url)
            .header("x-forwarded-for", "198.51.100.1")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(&proxy_url)
            .header("x-forwarded-for", "203.0.113.5")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    tokio::fs::write(&list_file, "198.51.100.1/32\n203.0.113.5/32\n")
        .await
        .unwrap();
    until(|| async {
        http.get(&proxy_url)
            .header("x-forwarded-for", "203.0.113.5")
            .send()
            .await
            .is_ok_and(|res| res.status() == StatusCode::FORBIDDEN)
    })
    .await;

    tokio::fs::write(&list_file, "<html>not valid</html>")
        .await
        .unwrap();
    let file_status: Value = http
        .post(format!("{admin_url}/api/v1/ip-lists/file_feed/refresh"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(file_status["entries"], 2);
    assert!(file_status["last_error"].as_str().is_some());
    assert_eq!(
        http.get(&proxy_url)
            .header("x-forwarded-for", "203.0.113.5")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    running.shutdown().await.unwrap();
}

async fn proxy_status_for(http: &Client, url: &str, xff: &str) -> StatusCode {
    http.get(url)
        .header("x-forwarded-for", xff)
        .send()
        .await
        .unwrap()
        .status()
}

fn api_ban_config(dir: &TempDir, addr: SocketAddr) -> VaelwayConfig {
    let mut cfg = config(dir, addr);
    cfg.security.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    cfg.security.ip_filter = Some(IpFilterConfig {
        deny_lists: vec!["bans".into()],
        ..Default::default()
    });
    cfg.security.ip_filter_use_forwarded_ip = true;
    cfg.ip_lists.insert(
        "bans".into(),
        IpListConfig::Api {
            max_entries: 100,
            default_ttl: None,
            allow_catch_all: false,
        },
    );
    cfg
}

#[tokio::test]
async fn ip_lists_api_ttl_reaper_expires_bans() {
    let a = backend("ok", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let cfg = api_ban_config(&dir, a.addr);
    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let http = client();
    let proxy_url = proxy(&running);
    let admin_url = admin(&running);

    assert_eq!(
        http.post(format!("{admin_url}/api/v1/ip-lists/bans/entries"))
            .bearer_auth(TOKEN)
            .json(&json!({"cidr": "203.0.113.99", "ttl": "1s", "reason": "burst"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        proxy_status_for(&http, &proxy_url, "203.0.113.99").await,
        StatusCode::FORBIDDEN
    );
    until(|| async {
        http.get(&proxy_url)
            .header("x-forwarded-for", "203.0.113.99")
            .send()
            .await
            .is_ok_and(|res| res.status() == StatusCode::OK)
    })
    .await;

    let mut bad_admin = cfg;
    bad_admin.admin.ip_filter = Some(IpFilterConfig {
        allow: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    });
    assert!(
        running
            .runtime_control()
            .apply_config_patch("test", "startup-only", bad_admin)
            .await
            .is_err()
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn ip_lists_api_persistence_restart_and_audit() {
    let a = backend("ok", StatusCode::OK).await;
    let dir = TempDir::new().unwrap();
    let cfg = api_ban_config(&dir, a.addr);
    let running = VaelwayRuntime::start(options(cfg.clone())).await.unwrap();
    let http = client();
    let admin_url = admin(&running);

    assert_eq!(
        http.post(format!("{admin_url}/api/v1/ip-lists/bans/entries"))
            .bearer_auth(TOKEN)
            .json(&json!({"cidr": "203.0.113.88/32", "reason": "manual"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let entries_page: Value = http
        .get(format!(
            "{admin_url}/api/v1/ip-lists/bans/entries?offset=0&limit=10"
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(entries_page["total"], 1);
    assert_eq!(entries_page["entries"][0]["cidr"], "203.0.113.88/32");
    running.shutdown().await.unwrap();

    let restarted = VaelwayRuntime::start(options(cfg)).await.unwrap();
    let restarted_proxy = proxy(&restarted);
    let restarted_admin = admin(&restarted);
    assert_eq!(
        proxy_status_for(&http, &restarted_proxy, "203.0.113.88").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.delete(format!(
            "{restarted_admin}/api/v1/ip-lists/bans/entries?cidr=203.0.113.88/32"
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        proxy_status_for(&http, &restarted_proxy, "203.0.113.88").await,
        StatusCode::OK
    );
    assert_eq!(
        http.delete(format!(
            "{restarted_admin}/api/v1/ip-lists/bans/entries?cidr=203.0.113.88/32"
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::NOT_FOUND
    );

    let audit: Value = http
        .get(format!(
            "{restarted_admin}/api/v1/audit?name_prefix=admin.ip_list"
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit["chain_valid"], true);
    let actions: Vec<&str> = audit["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert!(actions.contains(&"admin.ip_list.ban"), "{actions:?}");
    assert!(actions.contains(&"admin.ip_list.unban"), "{actions:?}");
    restarted.shutdown().await.unwrap();
}
