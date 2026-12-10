//! Deterministic workloads; fixture construction is outside timed iterations.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use metrics::Recorder;
use vaelway_core::config::{
    HttpRouteConfig, ListenerConfig, ServiceConfig, UpstreamConfig, VaelwayConfig,
    host_matches_pattern, normalize_http_path_strict,
};
use vaelway_core::snapshot::RuntimeSnapshot;
use vaelway_observability::prometheus::PrometheusRecorder;
use vaelway_proxy::CompiledRouter;

use crate::stats::{MicroResult, SampleStats};

pub fn fixture(routes: usize) -> VaelwayConfig {
    let mut cfg = VaelwayConfig::default();
    cfg.listeners.insert(
        "bench".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            ..ListenerConfig::default()
        },
    );
    for i in 0..routes.div_ceil(2) {
        cfg.services.insert(
            format!("s{i}"),
            ServiceConfig {
                upstreams: vec![UpstreamConfig {
                    address: "127.0.0.1:9000".into(),
                    ..UpstreamConfig::default()
                }],
                ..ServiceConfig::default()
            },
        );
    }
    for i in 0..routes {
        let mut route = HttpRouteConfig::for_service(format!("s{}", i / 2));
        route.hosts = vec!["bench.local".into()];
        route.paths = vec![format!("/route/{i}")];
        cfg.routes.insert(format!("r{i}"), route);
    }
    cfg
}

pub fn snapshot(cfg: VaelwayConfig, generation: u64) -> Result<Arc<RuntimeSnapshot>> {
    Ok(Arc::new(RuntimeSnapshot::compile(
        format!("bench-{generation}"),
        generation,
        cfg,
        &BTreeMap::new(),
    )?))
}

fn measure(
    iterations: usize,
    warmup: usize,
    mut operation: impl FnMut() -> Result<()>,
) -> Result<MicroResult> {
    for _ in 0..warmup {
        operation()?;
    }
    let start = Instant::now();
    let mut times = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let before = Instant::now();
        operation()?;
        times.push(before.elapsed());
    }
    Ok(MicroResult {
        iterations,
        stats: SampleStats::new(times, start.elapsed(), 0, 0),
    })
}

fn generated_ucl() -> Result<String> {
    let mut generated = String::from("version = 1\n");
    for i in 0..50 {
        writeln!(
            generated,
            "services \"s{i}\" {{ upstreams = [ {{ address = \"127.0.0.1:9000\" }} ] }}"
        )?;
    }
    for i in 0..100 {
        writeln!(
            generated,
            "routes \"r{i}\" {{ service = \"s{}\" paths = [\"/route/{i}\"] }}",
            i / 2
        )?;
    }
    Ok(generated)
}

pub fn run(iterations: usize, warmup: usize) -> Result<BTreeMap<String, MicroResult>> {
    anyhow::ensure!(iterations > 0, "iterations must be positive");
    let mut results = BTreeMap::new();
    let generated = generated_ucl()?;
    for (name, input) in [
        (
            "ucl_parse_small",
            include_str!("../../../examples/vaelway.ucl"),
        ),
        ("ucl_parse_100_routes", &generated),
    ] {
        results.insert(
            name.into(),
            measure(iterations, warmup, || {
                black_box(vaelway_config::ucl::parse_ucl_str(black_box(input))?);
                Ok(())
            })?,
        );
    }
    results.insert(
        "path_normalize_strict".into(),
        measure(iterations, warmup, || {
            for path in ["/api/v1/items", "/api/./v1/../items"] {
                black_box(normalize_http_path_strict(black_box(path)))?;
            }
            Ok(())
        })?,
    );
    results.insert(
        "host_wildcard_match".into(),
        measure(iterations, warmup, || {
            for (host, pattern) in [
                ("api.example.com", "api.example.com"),
                ("api.example.com", "*.example.com"),
                ("a.b.example.com", "*.example.com"),
            ] {
                black_box(host_matches_pattern(black_box(host), black_box(pattern)));
            }
            Ok(())
        })?,
    );
    let cfg = fixture(100);
    results.insert(
        "snapshot_compile_100_routes".into(),
        measure(iterations, warmup, || {
            black_box(CompiledRouter::new(snapshot(black_box(cfg.clone()), 1)?)?);
            Ok(())
        })?,
    );
    for count in [10, 100, 1000] {
        let router = CompiledRouter::new(snapshot(fixture(count), 1)?)?;
        let headers = http::HeaderMap::new();
        let paths = [
            "/route/0".to_string(),
            format!("/route/{}", count / 2),
            format!("/route/{}", count - 1),
            "/missing".into(),
        ];
        let mut i = 0;
        results.insert(
            format!("router_lookup_{count}_routes"),
            measure(iterations, warmup, || {
                black_box(router.route(
                    black_box("bench.local"),
                    black_box(&paths[i % paths.len()]),
                    &http::Method::GET,
                    &headers,
                ));
                i += 1;
                Ok(())
            })?,
        );
    }
    let recorder = PrometheusRecorder::new();
    for i in 0..100 {
        let key = metrics::Key::from_parts(
            "bench_requests_total",
            vec![metrics::Label::new("series", i.to_string())],
        );
        recorder
            .register_counter(
                &key,
                &metrics::Metadata::new("bench", metrics::Level::INFO, None),
            )
            .increment(1);
    }
    let handle = recorder.handle();
    results.insert(
        "prometheus_render_100_series".into(),
        measure(iterations, warmup, || {
            black_box(handle.render());
            Ok(())
        })?,
    );
    Ok(results)
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_iteration_smoke() {
        let results = super::run(1, 0).unwrap();
        assert_eq!(results.len(), 9);
        assert!(results.values().all(|r| r.stats.samples == 1));
    }
}
