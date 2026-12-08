#![allow(
    dead_code,
    reason = "shared fixtures are used by separate protocol test binaries"
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use vaelway_core::config::{
    HttpRouteConfig, ListenerConfig, ServiceConfig, UpstreamConfig, VaelwayConfig,
};
use vaelway_core::snapshot::RuntimeSnapshot;
use vaelway_deploy::SlotOutcomeRecorder;
use vaelway_observability::{AccessLogger, OtlpSpanExporter};
use vaelway_proxy::{HealthRegistry, ProxyEngine};
use vaelway_tls::{AcmeChallengeRegistry, DynamicCertResolver};

#[allow(deprecated)]
pub(crate) fn ring() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub(crate) fn config(address: SocketAddr) -> VaelwayConfig {
    let mut config = VaelwayConfig::default();
    config.listeners.insert(
        "test".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            h2c: true,
            drain_timeout: Duration::from_secs(1).into(),
            ..ListenerConfig::default()
        },
    );
    config.services.insert(
        "app".into(),
        ServiceConfig {
            upstreams: vec![UpstreamConfig {
                address: address.to_string(),
                ..UpstreamConfig::default()
            }],
            ..ServiceConfig::default()
        },
    );
    config
        .routes
        .insert("app".into(), HttpRouteConfig::for_service("app"));
    config
}

pub(crate) fn snapshot(config: VaelwayConfig, generation: u64) -> Arc<RuntimeSnapshot> {
    Arc::new(
        RuntimeSnapshot::compile(
            format!("test-{generation}"),
            generation,
            config,
            &BTreeMap::new(),
        )
        .unwrap(),
    )
}

pub(crate) struct Running {
    pub engine: Arc<ProxyEngine>,
    pub address: SocketAddr,
    pub stop: watch::Sender<bool>,
    pub acme: Arc<AcmeChallengeRegistry>,
}
impl Running {
    pub(crate) async fn new(config: VaelwayConfig) -> Self {
        ring();
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let certificate = vaelway_tls::DevCa::generate_self_signed(
            &["localhost".into(), "a.db.local".into(), "b.db.local".into()],
            1,
        )
        .unwrap();
        resolver.upsert_cert(&certificate).unwrap();
        resolver.set_fallback_from_stored(&certificate).unwrap();
        let snapshot = snapshot(config, 1);
        let health = Arc::new(HealthRegistry::new(snapshot.clone()));
        let acme = Arc::new(AcmeChallengeRegistry::new());
        let engine = Arc::new(
            ProxyEngine::new(
                snapshot,
                resolver,
                health,
                Arc::new(SlotOutcomeRecorder::new()),
                acme.clone(),
                Arc::new(AccessLogger::noop()),
                Arc::new(OtlpSpanExporter::disabled()),
            )
            .unwrap(),
        );
        let (stop, receiver) = watch::channel(false);
        let listeners = engine.start_listeners(receiver).await.unwrap();
        Self {
            engine,
            address: listeners[0].bind,
            stop,
            acme,
        }
    }
    pub(crate) async fn shutdown(&self) {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), self.engine.wait_for_shutdown())
            .await
            .unwrap()
            .unwrap();
    }
    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

pub(crate) async fn backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let app = axum::Router::new().fallback(|request: axum::extract::Request| async {
            let path = request.uri().path_and_query().unwrap().to_string();
            let headers: BTreeMap<_, _> = request.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned())).collect();
            let body = axum::body::to_bytes(request.into_body(), 1_000_000).await.unwrap();
            axum::Json(serde_json::json!({"path": path, "headers": headers, "body": String::from_utf8_lossy(&body)}))
        });
        axum::serve(listener, app).await.unwrap();
    });
    (addr, task)
}
