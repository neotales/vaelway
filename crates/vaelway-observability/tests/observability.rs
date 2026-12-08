//! Integration tests for `vaelway-observability`.

use std::fs;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use serde_json::{Value, json};
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use vaelway_core::config::{
    FileLogConfig, LogFormat, LogRotation, ObservabilityConfig, OtelConfig,
};
use vaelway_core::types::ConfigDuration;
use vaelway_observability::{
    AccessLogEntry, AccessLogger, OtlpSpanExporter, PrometheusRecorder, SpanKind, SpanRecord,
    SpanStatusCode, TraceContext, VaelwayAuditLog, init_logging, install_prometheus_recorder,
    metric_names,
};
use vaelx_audit_core::AuditOutcome;

#[test]
fn prometheus_recorder_renders_004_format() {
    let recorder = PrometheusRecorder::new();
    let handle = recorder.handle();

    metrics::with_local_recorder(&recorder, || {
        metrics::describe_counter!(
            metric_names::HTTP_REQUESTS_TOTAL,
            "Total HTTP requests handled"
        );
        metrics::describe_histogram!(
            metric_names::HTTP_REQUEST_DURATION_SECONDS,
            "HTTP request latency in seconds"
        );

        metrics::counter!(
            metric_names::HTTP_REQUESTS_TOTAL,
            "route" => "api",
            "status" => "200",
            "note" => "ok\"quoted\"\nline\\slash"
        )
        .increment(8);

        let conns = metrics::gauge!(metric_names::ACTIVE_CONNECTIONS, "listener" => "https");
        conns.set(10.0);
        conns.increment(5.0);
        conns.decrement(3.0);

        metrics::gauge!(
            metric_names::CERT_EXPIRY_TIMESTAMP_SECONDS,
            "domain" => "a.example.com"
        )
        .set(1_900_000_000.0);

        let hist = metrics::histogram!(
            metric_names::HTTP_REQUEST_DURATION_SECONDS,
            "route" => "api"
        );
        for _ in 0..50 {
            hist.record(0.004);
        }
        for _ in 0..50 {
            hist.record(0.04);
        }
    });

    let rendered = handle.render();
    assert!(rendered.contains("# HELP vaelway_http_requests_total Total HTTP requests handled"));
    assert!(rendered.contains("# TYPE vaelway_http_requests_total counter"));
    assert!(rendered.contains("# TYPE vaelway_active_connections gauge"));
    assert!(rendered.contains("# TYPE vaelway_http_request_duration_seconds histogram"));
    assert!(rendered.contains(r#"note="ok\"quoted\"\nline\\slash""#));
    assert!(rendered.contains(r#"vaelway_active_connections{listener="https"} 12"#));
    assert!(
        rendered
            .contains(r#"vaelway_http_request_duration_seconds_bucket{route="api",le="0.005"} 50"#)
    );
    assert!(
        rendered
            .contains(r#"vaelway_http_request_duration_seconds_bucket{route="api",le="0.05"} 100"#)
    );
    assert!(
        rendered
            .contains(r#"vaelway_http_request_duration_seconds_bucket{route="api",le="+Inf"} 100"#)
    );
    assert!(rendered.contains(r#"vaelway_http_request_duration_seconds_count{route="api"} 100"#));

    let active_pos = rendered.find("# TYPE vaelway_active_connections").unwrap();
    let cert_pos = rendered
        .find("# TYPE vaelway_cert_expiry_timestamp_seconds")
        .unwrap();
    let http_pos = rendered
        .find("# TYPE vaelway_http_request_duration_seconds")
        .unwrap();
    assert!(active_pos < cert_pos && cert_pos < http_pos);
}

#[test]
fn prometheus_summary_computes_breakdowns_and_quantiles() {
    let recorder = PrometheusRecorder::new();
    let handle = recorder.handle();

    metrics::with_local_recorder(&recorder, || {
        metrics::counter!(metric_names::HTTP_REQUESTS_TOTAL, "status" => "200").increment(8);
        metrics::counter!(metric_names::HTTP_REQUESTS_TOTAL, "status" => "404").increment(2);
        metrics::counter!(metric_names::HTTP_REQUESTS_TOTAL, "status" => "503").increment(1);
        metrics::counter!(metric_names::CONFIG_RELOADS_TOTAL, "source" => "file").increment(3);
        metrics::counter!(metric_names::CONFIG_RELOAD_ERRORS_TOTAL, "source" => "file")
            .increment(1);
        metrics::counter!(metric_names::DEPLOY_ROLLBACKS_TOTAL, "service" => "api").increment(2);
        metrics::gauge!(metric_names::ACTIVE_CONNECTIONS, "listener" => "https").set(12.0);
        metrics::gauge!(metric_names::CERT_EXPIRY_TIMESTAMP_SECONDS, "domain" => "b.example.com")
            .set(2_000_000_000.0);
        metrics::gauge!(metric_names::CERT_EXPIRY_TIMESTAMP_SECONDS, "domain" => "a.example.com")
            .set(1_900_000_000.0);
        metrics::gauge!(metric_names::CIRCUIT_BREAKER_STATE, "service" => "api").set(1.0);

        let hist = metrics::histogram!(
            metric_names::HTTP_REQUEST_DURATION_SECONDS,
            "route" => "api"
        );
        for _ in 0..50 {
            hist.record(0.004);
        }
        for _ in 0..45 {
            hist.record(0.04);
        }
        for _ in 0..5 {
            hist.record(0.4);
        }
    });

    let summary = handle.summary();
    assert_eq!(summary.total_requests, 11);
    assert_eq!(summary.status_2xx, 8);
    assert_eq!(summary.status_4xx, 2);
    assert_eq!(summary.status_5xx, 1);
    assert_eq!(summary.active_connections, 12);
    assert_eq!(summary.config_reloads_total, 3);
    assert_eq!(summary.config_reload_errors_total, 1);
    assert_eq!(summary.deploy_rollbacks_total, 2);
    assert_eq!(
        summary.cert_min_expiry_timestamp_seconds,
        Some(1_900_000_000.0)
    );
    assert_eq!(summary.open_circuit_breakers, 1);
    assert!((summary.latency_p50_ms - 5.0).abs() < 0.01);
    assert!((summary.latency_p95_ms - 50.0).abs() < 0.01);
    assert!(summary.latency_p99_ms > 250.0 && summary.latency_p99_ms <= 500.0);
}

#[test]
fn install_prometheus_recorder_is_idempotent() {
    let h1 = install_prometheus_recorder();
    let h2 = install_prometheus_recorder();
    metrics::counter!("vaelway_test_global_counter").increment(1);
    assert!(h1.render().contains("vaelway_test_global_counter"));
    assert!(h2.render().contains("vaelway_test_global_counter"));
}

#[test]
fn trace_context_parses_w3c_headers_and_creates_child_spans() {
    let inbound = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let parent = TraceContext::from_traceparent(inbound, Some("rojo=00f067aa0ba902b7"))
        .expect("valid traceparent");
    assert_eq!(parent.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(parent.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_ne!(parent.span_id, "00f067aa0ba902b7");
    assert_eq!(parent.span_id.len(), 16);
    assert!(parent.is_sampled());
    assert_eq!(parent.trace_state.as_deref(), Some("rojo=00f067aa0ba902b7"));

    let child = parent.child_span().expect("child span");
    assert_eq!(child.trace_id, parent.trace_id);
    assert_eq!(
        child.parent_span_id.as_deref(),
        Some(parent.span_id.as_str())
    );
    assert_ne!(child.span_id, parent.span_id);
    assert_eq!(
        child.to_traceparent(),
        format!("00-{}-{}-01", child.trace_id, child.span_id)
    );

    let otel_ctx = child.to_otel_context();
    assert_eq!(otel_ctx.trace_id.as_deref(), Some(child.trace_id.as_str()));
    assert_eq!(otel_ctx.span_id.as_deref(), Some(child.span_id.as_str()));

    assert!(TraceContext::from_traceparent("invalid", None).is_none());
    assert!(
        TraceContext::from_traceparent(
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            None
        )
        .is_none()
    );

    let root = TraceContext::from_headers(None, None, Some("vaelway-proxy".to_owned()))
        .expect("generated root");
    assert_eq!(root.trace_id.len(), 32);
    assert_eq!(root.span_id.len(), 16);
    assert!(root.parent_span_id.is_none());
}

#[tokio::test]
async fn otlp_exporter_posts_valid_resource_spans_to_mock_collector() {
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/traces",
            post(
                |State(store): State<Arc<Mutex<Vec<Value>>>>, Json(payload): Json<Value>| async move {
                    store.lock().unwrap().push(payload);
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&received));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = OtelConfig {
        enabled: true,
        service_name: "vaelway-test".to_owned(),
        endpoint: Some(format!("http://{addr}")),
        sample_rate: 1.0,
        export_interval: ConfigDuration::from_millis(50),
        batch_size: 4,
    };

    let exporter = OtlpSpanExporter::new(&cfg).expect("create otlp exporter");
    let root = TraceContext::new_root(Some("vaelway-test".to_owned()), true).expect("root");
    let child = root.child_span().expect("child");

    let span1 = SpanRecord::from_context(&root, "HTTP GET /api", SpanKind::Server)
        .with_status(SpanStatusCode::Ok, None)
        .with_attribute("http.status_code", 200_i64);
    let span2 = SpanRecord::from_context(&child, "upstream.request", SpanKind::Client)
        .with_status(SpanStatusCode::Ok, None)
        .with_attribute("server.address", "127.0.0.1:8081");

    exporter.record_span(span1);
    exporter.record_span(span2);
    exporter.shutdown().await;
    server.abort();

    let payloads = received.lock().unwrap();
    assert_eq!(payloads.len(), 1);
    let body = &payloads[0];
    assert_eq!(
        body["resourceSpans"][0]["resource"]["attributes"][0]["key"],
        json!("service.name")
    );
    assert_eq!(
        body["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
        json!("vaelway-test")
    );
    let exported_spans = body["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .expect("spans array");
    assert_eq!(exported_spans.len(), 2);
    assert_eq!(exported_spans[0]["traceId"], json!(root.trace_id));
    assert_eq!(exported_spans[1]["parentSpanId"], json!(root.span_id));
}

#[test]
fn access_logger_writes_json_and_combined_formats() {
    let dir = tempdir().expect("tempdir");

    let json_path = dir.path().join("logs/access.json.log");
    let combined_path = dir.path().join("logs/access.combined.log");

    let entry = AccessLogEntry {
        timestamp: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_765_224_674),
        client_ip: "203.0.113.10".to_owned(),
        method: "GET".to_owned(),
        host: "api.example.com".to_owned(),
        path: "/v1/orders".to_owned(),
        status: 200,
        bytes_sent: 512,
        latency_ms: 4.25,
        service: Some("orders".to_owned()),
        slot: Some("green".to_owned()),
        upstream: Some("127.0.0.1:8081".to_owned()),
        trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
        tls_version: Some("TLSv1.3".to_owned()),
        user_agent: Some("vaelway-test/1.0".to_owned()),
        protocol: "HTTP/2.0".to_owned(),
    };

    {
        let json_logger = AccessLogger::from_config(&FileLogConfig {
            enabled: true,
            path: json_path.clone(),
            format: LogFormat::Json,
            rotation: LogRotation::Never,
        })
        .expect("json logger");
        assert!(json_logger.is_enabled());
        json_logger.log(&entry);
    }

    {
        let combined_logger = AccessLogger::from_config(&FileLogConfig {
            enabled: true,
            path: combined_path.clone(),
            format: LogFormat::Combined,
            rotation: LogRotation::Never,
        })
        .expect("combined logger");
        combined_logger.log(&entry);
    }

    let noop = AccessLogger::from_config(&FileLogConfig {
        enabled: false,
        path: dir.path().join("should-not-exist.log"),
        format: LogFormat::Json,
        rotation: LogRotation::Never,
    })
    .expect("noop logger");
    assert!(!noop.is_enabled());
    noop.log(&entry);
    assert!(!dir.path().join("should-not-exist.log").exists());

    let json_content = fs::read_to_string(&json_path).expect("read json log");
    let parsed: Value = serde_json::from_str(json_content.trim()).expect("valid json line");
    assert_eq!(parsed["client_ip"], json!("203.0.113.10"));
    assert_eq!(parsed["service"], json!("orders"));
    assert_eq!(parsed["status"], json!(200));

    let combined_content = fs::read_to_string(&combined_path).expect("read combined log");
    assert!(combined_content.contains("203.0.113.10 - - ["));
    assert!(
        combined_content.contains(r#""GET /v1/orders HTTP/2.0" 200 512 "-" "vaelway-test/1.0""#)
    );

    // Safe to call multiple times in tests
    let obs_cfg = ObservabilityConfig {
        log_level: "info".to_owned(),
        ..ObservabilityConfig::default()
    };
    let _g1 = init_logging(&obs_cfg).expect("init_logging 1");
    let _g2 = init_logging(&obs_cfg).expect("init_logging 2");
}

#[tokio::test]
async fn audit_log_writes_hash_chained_jsonl_and_detects_tampering() {
    let dir = tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit/events.jsonl");

    let trace = TraceContext::new_root(Some("vaelway-admin".to_owned()), true).expect("trace");
    let audit = VaelwayAuditLog::open(&audit_path, "vaelway-admin").expect("open audit log");

    audit
        .record_mutation(
            "deploy.promote",
            Some("agent:deployer"),
            Some("127.0.0.1"),
            Some(&trace),
            AuditOutcome::Ok,
            json!({"service": "api", "slot": "green"}),
        )
        .await
        .expect("record 1");
    audit
        .record_mutation(
            "config.reload",
            Some("operator"),
            Some("127.0.0.1"),
            Some(&trace),
            AuditOutcome::Ok,
            json!({"revision_id": "rev-0002"}),
        )
        .await
        .expect("record 2");
    audit.shutdown().await.expect("shutdown audit");

    // Reopen from disk and append a third record continuing the hash chain
    let reopened = VaelwayAuditLog::open(&audit_path, "vaelway-admin").expect("reopen audit log");
    reopened
        .record_mutation(
            "deploy.rollback",
            Some("auto_rollback"),
            None,
            Some(&trace),
            AuditOutcome::Denied,
            json!({"reason": "5xx threshold"}),
        )
        .await
        .expect("record 3");
    reopened.flush().await.expect("flush");

    let res = reopened
        .query(10, Some("deploy."))
        .await
        .expect("query deploy.*");
    assert!(res.chain_valid);
    assert_eq!(res.total, 2);
    assert_eq!(res.records.len(), 2);
    assert_eq!(
        res.records[0].otel.trace_id.as_deref(),
        Some(trace.trace_id.as_str())
    );

    // Tamper with the first line on disk and confirm chain verification detects it
    let raw = fs::read_to_string(&audit_path).expect("read jsonl");
    let tampered = raw.replacen("agent:deployer", "attacker", 1);
    assert_ne!(raw, tampered);
    fs::write(&audit_path, tampered).expect("write tampered jsonl");

    let after_tamper = reopened.query(10, None).await.expect("query after tamper");
    assert!(!after_tamper.chain_valid);
    assert!(!reopened.verify_chain().expect("verify_chain"));
}
