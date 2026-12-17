//! Compiled CLI and combined control/data-plane end-to-end coverage; loopback only.
#![allow(deprecated)] // The workspace explicitly mandates the ring crypto provider.

mod support;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, routing::get};
use rustls_pki_types::ServerName;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use vaelway_core::config::{
    CertStoreConfig, ListenerConfig, ListenerProtocol, LogRotation, TcpServiceConfig, TcpTlsMode,
    UpstreamConfig, VaelwayConfig,
};
use vaelway_core::traits::CertificateStore;
use vaelway_runtime::{RuntimeOptions, VaelwayRuntime};
use vaelway_tls::FileCertificateStore;

const BIN: &str = env!("CARGO_BIN_EXE_vaelway");
const TOKEN: &str = "wu9-private-token";

#[test]
fn product_readiness_validate_and_explain_static_auth_and_unlimited() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("products.json"), serde_json::json!({
        "services": {"app": {"upstreams": [{"address": "127.0.0.1:9000"}],
            "health_check": {"host": "vault.example.com"}, "upstream_host": "backend.example.com"}},
        "routes": {
            "health": {"paths": ["/health"], "respond": {"body": "{\"ok\":true}", "content_type": "application/json"},
                "forward_auth": {"url": "http://127.0.0.1:8080/forward-auth"}, "max_body_bytes": 0},
            "app": {"paths": ["/app"], "service": "app"},
            "old": {"paths": ["/old"], "redirect": {"to": "/health"}}
        }
    }).to_string()).unwrap();
    parsed(
        &cli(dir.path(), &["validate", "-c", "products.json", "--json"]),
        0,
    );
    let explain = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                "products.json",
                "--host",
                "example.com",
                "--path",
                "/health",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(explain["respond"]["status"], 200);
    assert_eq!(
        explain["middleware"]["effective_max_body_bytes"],
        "unlimited"
    );
    assert_eq!(explain["middleware"]["forward_auth"]["timeout"], "5s");
    for path in ["/health", "/app", "/old"] {
        let output = cli(
            dir.path(),
            &[
                "explain",
                "-c",
                "products.json",
                "--host",
                "example.com",
                "--path",
                path,
            ],
        );
        assert!(output.status.success());
        assert_ne!(output.stdout, [] as [u8; 0]);
    }
}

#[test]
fn doctor_dns01_checks_service_account_file_without_mutation() {
    let dir = TempDir::new().unwrap();
    let account = dir.path().join("service-account.json");
    let state = dir.path().join("uncreated-state");
    let config = serde_json::json!({
        "state_dir":state,
        "tls":{"store":{"type":"memory"}},
        "acme":{
            "enabled":true,"email":"ops@example.com","agree_tos":true,"challenge":"dns-01",
            "dns":{"provider":"google_cloud_dns","project":"p","managed_zone":"z","service_account_file":account}
        }
    });
    fs::write(dir.path().join("dns.json"), config.to_string()).unwrap();
    let absent = parsed(&cli(dir.path(), &["doctor", "-c", "dns.json", "--json"]), 1);
    assert!(
        absent["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["check"] == "acme.dns" && check["status"] == "fail")
    );
    assert!(!account.exists());
    assert!(!state.exists());
    let contents = br#"{"client_email":"test@example.com","private_key":"fixture"}"#;
    fs::write(&account, contents).unwrap();
    let present = parsed(&cli(dir.path(), &["doctor", "-c", "dns.json", "--json"]), 0);
    assert!(
        present["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["check"] == "acme.dns" && check["status"] == "pass")
    );
    assert_eq!(fs::read(account).unwrap(), contents);
    assert!(!state.exists());
}

#[cfg(unix)]
#[test]
fn doctor_checks_exec_hook_file_and_httpreq_urls() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("uncreated-state");
    let hook = dir.path().join("dns-hook");
    fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o644)).unwrap();
    let config = serde_json::json!({
        "state_dir":state,
        "tls":{"store":{"type":"memory"}},
        "acme":{
            "enabled":true,"email":"ops@example.com","agree_tos":true,"challenge":"dns-01",
            "dns":{"provider":"exec","program":hook}
        }
    });
    fs::write(dir.path().join("exec.json"), config.to_string()).unwrap();
    let absent = parsed(
        &cli(dir.path(), &["doctor", "-c", "exec.json", "--json"]),
        1,
    );
    assert!(
        absent["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["check"] == "acme.dns" && check["status"] == "fail"),
        "{absent}"
    );
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let present = parsed(
        &cli(dir.path(), &["doctor", "-c", "exec.json", "--json"]),
        0,
    );
    assert!(
        present["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["check"] == "acme.dns" && check["status"] == "pass"),
        "{present}"
    );

    let config = serde_json::json!({
        "state_dir":state,
        "tls":{"store":{"type":"memory"}},
        "acme":{
            "enabled":true,"email":"ops@example.com","agree_tos":true,"challenge":"dns-01",
            "dns":{"provider":"httpreq","endpoint":"https://hooks.example.com/dns","auth_token":"secret-token"}
        }
    });
    fs::write(dir.path().join("hook.json"), config.to_string()).unwrap();
    let present = parsed(
        &cli(dir.path(), &["doctor", "-c", "hook.json", "--json"]),
        0,
    );
    assert!(
        present["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["check"] == "acme.dns" && check["status"] == "pass"),
        "{present}"
    );
    // An http:// webhook without allow_insecure_http fails validation outright.
    let config = serde_json::json!({
        "state_dir":state,
        "tls":{"store":{"type":"memory"}},
        "acme":{
            "enabled":true,"email":"ops@example.com","agree_tos":true,"challenge":"dns-01",
            "dns":{"provider":"httpreq","endpoint":"http://hooks.example.com/dns"}
        }
    });
    fs::write(dir.path().join("hook-http.json"), config.to_string()).unwrap();
    let rejected = cli(dir.path(), &["doctor", "-c", "hook-http.json", "--json"]);
    let rejected: Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rejected["ok"], false, "{rejected}");
}

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(dir)
        .env_remove("VAELWAY_ADMIN_URL")
        .env_remove("VAELWAY_ADMIN_TOKEN")
        .args(args)
        .output()
        .expect("execute compiled vaelway")
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "complete real-runtime TLS import/delete lifecycle"
)]
async fn real_runtime_cert_import_delete_preserves_static_tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    let static_cert =
        vaelway_tls::DevCa::generate_self_signed(&["static.example.com".into()], 1).unwrap();
    let cert_path = dir.path().join("static.pem");
    let key_path = dir.path().join("static.key");
    fs::write(&cert_path, &static_cert.cert_chain_pem).unwrap();
    fs::write(&key_path, static_cert.private_key_pem.as_bytes()).unwrap();
    let mut config = VaelwayConfig {
        state_dir: dir.path().join("state"),
        ..VaelwayConfig::default()
    };
    config.tls.store = CertStoreConfig::Memory;
    config
        .tls
        .static_certs
        .push(vaelway_core::config::StaticCertEntry {
            domains: vec!["static.example.com".into()],
            cert_pem: cert_path,
            key_pem: key_path,
        });
    config.admin.enabled = true;
    config.admin.bind = "127.0.0.1:0".parse().unwrap();
    config
        .admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));
    config.listeners.insert(
        "https".into(),
        ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ListenerProtocol::Https,
            tls: true,
            ..ListenerConfig::default()
        },
    );
    config.routes.insert(
        "health".into(),
        vaelway_core::config::HttpRouteConfig {
            respond: Some(vaelway_core::config::StaticResponseConfig {
                body: "ok".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(config),
        ..RuntimeOptions::default()
    })
    .await
    .unwrap();
    let address = running.listeners()[0].bind;
    let client = || {
        reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .resolve("static.example.com", address)
            .resolve("import.example.com", address)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
    };
    let static_url = format!("https://static.example.com:{}/", address.port());
    let import_url = format!("https://import.example.com:{}/", address.port());
    assert_eq!(
        client().get(&static_url).send().await.unwrap().status(),
        200
    );
    let cert = vaelway_tls::DevCa::generate_self_signed(&["import.example.com".into()], 1).unwrap();
    let admin = format!("http://{}", running.admin_addr().unwrap());
    let http = reqwest::Client::new();
    let res = http.post(format!("{admin}/api/v1/certs/import")).bearer_auth(TOKEN).json(&serde_json::json!({
        "id": "imported", "cert_chain_pem": cert.cert_chain_pem, "private_key_pem": cert.private_key_pem.as_str()
    })).send().await.unwrap();
    assert_eq!(res.status(), 201);
    assert_eq!(
        client()
            .get(&import_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "ok"
    );
    assert_eq!(
        client().get(&static_url).send().await.unwrap().status(),
        200
    );
    assert_eq!(
        http.delete(format!("{admin}/api/v1/certs/imported"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(client().get(&import_url).send().await.is_err());
    assert_eq!(
        client().get(&static_url).send().await.unwrap().status(),
        200
    );
    running.shutdown().await.unwrap();
}

fn parsed(output: &Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout is exactly one JSON document")
}

fn committed_cert_path(certs: &Path) -> std::path::PathBuf {
    let pointer = fs::read_dir(certs)
        .unwrap()
        .flatten()
        .find(|entry| entry.path().extension().is_some_and(|ext| ext == "current"))
        .expect("committed certificate pointer");
    certs
        .join("bundles")
        .join(fs::read_to_string(pointer.path()).unwrap())
        .join("cert.pem")
}

#[test]
fn offline_init_validate_all_formats_schemas_and_local_certificate() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    for format in ["ucl", "toml", "yaml", "json"] {
        let path = format!("vaelway.{format}");
        for dev_ca in [false, true] {
            let mut args = vec!["init", "--format", format, "-o", &path, "--json", "--force"];
            if dev_ca {
                args.extend(["--with-dev-ca", "--state-dir", "local-state"]);
            }
            assert_eq!(parsed(&cli(dir.path(), &args), 0)["ok"], true);
            let report = parsed(
                &cli(
                    dir.path(),
                    &["validate", "-c", &path, "--print-resolved", "--json"],
                ),
                0,
            );
            assert_eq!(report["ok"], true);
            if dev_ca {
                assert_eq!(report["config"]["tls"]["dev_ca"]["enabled"], true);
                assert_eq!(report["config"]["state_dir"], "local-state");
                assert!(committed_cert_path(&dir.path().join("local-state/certs")).exists());
            }
        }
        let before = fs::read(dir.path().join(&path)).unwrap();
        parsed(&cli(dir.path(), &["init", "-o", &path, "--json"]), 1);
        assert_eq!(fs::read(dir.path().join(path)).unwrap(), before);
    }
    let schema = parsed(&cli(dir.path(), &["schema", "--json"]), 0);
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    let openapi = parsed(&cli(dir.path(), &["schema", "--kind", "openapi"]), 0);
    assert_eq!(openapi["openapi"], "3.1.0");
    parsed(
        &cli(dir.path(), &["schema", "-o", "schema.json", "--json"]),
        0,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(dir.path().join("schema.json")).unwrap())
            .unwrap(),
        schema
    );
    parsed(
        &cli(
            dir.path(),
            &[
                "cert",
                "self-signed",
                "localhost",
                "--local",
                "--state-dir",
                "self",
                "--json",
            ],
        ),
        0,
    );
    let cert_path = committed_cert_path(&dir.path().join("self/certs"));
    let pem = fs::read_to_string(&cert_path).unwrap();
    let (_, cert) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    assert!(
        cert.parse_x509()
            .unwrap()
            .subject_alternative_name()
            .unwrap()
            .is_some()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(cert_path.with_file_name("key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.path().join("local-state/certs/dev-ca.key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

fn debug_config(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("debug.ucl");
    fs::write(&path, r#"
        state_dir = "./state";
        tls { store { type = memory; } }
        listeners "http" { bind = "127.0.0.1:0"; }
        services "api" {
            slots "blue" { weight = 100; upstreams = [{ address = "127.0.0.1:1"; }]; }
            slots "green" { weight = 0; upstreams = [{ address = "127.0.0.1:2"; }]; }
            slot_pinning { header = "X-Slot"; cookie = slot; }
        }
        routes "api" {
            hosts = ["api.local"]; paths = ["/api/{*rest}"]; methods = [GET]; service = api;
            priority = 10; rewrite { strip_prefix = "/api"; add_prefix = "/v2"; }
            rate_limit { per_second = 100; } max_body_bytes = "1mb";
        }
        routes "host" { hosts = ["other.local"]; service = api; }
        routes "path" { hosts = ["api.local"]; paths = ["/other"]; service = api; }
        routes "method" { hosts = ["api.local"]; paths = ["/api/{*rest}"]; methods = [POST]; service = api; }
        routes "header" { hosts = ["api.local"]; paths = ["/api/{*rest}"]; headers { x-required = "yes"; } service = api; }
    "#).unwrap();
    path
}

#[test]
fn offline_validation_errors_doctor_hints_and_explain_rejections() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    let path = debug_config(dir.path());
    let path = path.to_str().unwrap();
    let report = parsed(&cli(dir.path(), &["doctor", "-c", path, "--json"]), 0);
    assert_eq!(report["ok"], true);
    let failed = parsed(
        &cli(
            dir.path(),
            &["doctor", "-c", path, "--check-upstreams", "--json"],
        ),
        1,
    );
    assert_eq!(failed["ok"], false);
    for check in failed["checks"].as_array().unwrap() {
        if check["status"] != "pass" {
            assert_ne!(check["hint"].as_str().unwrap(), "");
        }
    }
    let args = [
        "explain",
        "-c",
        path,
        "--host",
        "api.local",
        "--path",
        "/api/../api/v1/users",
        "--method",
        "GET",
        "--json",
    ];
    let report = parsed(&cli(dir.path(), &args), 0);
    assert_eq!(report["normalized_path"], "/api/v1/users");
    assert_eq!(report["matched_route"], "api");
    assert_eq!(report["rewritten_path"], "/v2/v1/users");
    assert_eq!(report["middleware"]["max_body_bytes"], 1_000_000);
    assert_eq!(report["slot_weights"]["blue"], 100);
    assert_eq!(report["effective_slot"], "blue");
    for (route, reason) in [
        ("host", "host:"),
        ("path", "path:"),
        ("method", "method:"),
        ("header", "header:"),
    ] {
        let candidate = report["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["route"] == route)
            .unwrap();
        assert!(
            candidate["rejections"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value.as_str().unwrap().starts_with(reason))
        );
    }
    for pin in [
        ["--header", "x-slot:green"],
        ["--header", "cookie: slot=green"],
        ["--slot-pin", "green"],
    ] {
        let mut args = args.to_vec();
        args.extend(pin);
        assert_eq!(
            parsed(&cli(dir.path(), &args), 0)["effective_slot"],
            "green"
        );
    }
    fs::write(dir.path().join("invalid.json"), r#"{"version":99}"#).unwrap();
    let report = parsed(
        &cli(dir.path(), &["validate", "-c", "invalid.json", "--json"]),
        2,
    );
    assert_eq!(report["issues"][0]["path"], "version");
    fs::write(dir.path().join("syntax.ucl"), "routes {").unwrap();
    assert_eq!(
        parsed(
            &cli(dir.path(), &["validate", "-c", "syntax.ucl", "--json"]),
            2
        )["issues"][0]["path"],
        "$"
    );
    parsed(
        &cli(
            dir.path(),
            &["deploy", "shift", "api", "--weight", "blue=101", "--json"],
        ),
        2,
    );
    parsed(
        &cli(
            dir.path(),
            &["explain", "--header", "not-a-header", "--json"],
        ),
        2,
    );
    parsed(&cli(dir.path(), &["--json", "--not-a-flag"]), 2);
}

#[test]
fn hardening_validate_explain_matchit_ipv6_and_doctor_readonly_certificate_inspection() {
    let dir = TempDir::new().unwrap();
    let path = debug_config(dir.path());
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace("/api/{*rest}", "/{*rest}/tail")).unwrap();
    let path_arg = path.to_str().unwrap();
    assert_eq!(
        parsed(&cli(dir.path(), &["validate", "-c", path_arg, "--json"]), 2)["ok"],
        false
    );
    assert!(
        !cli(
            dir.path(),
            &["explain", "-c", path_arg, "--host", "api.local", "--json"]
        )
        .status
        .success()
    );
    fs::write(&path, original.replace("api.local", "[::1]")).unwrap();
    let explained = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                path_arg,
                "--host",
                "[::1]:8080",
                "--path",
                "/api/users",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(explained["host"], "[::1]");
    assert_eq!(explained["matched_route"], "api");
    let certs = dir.path().join("readonly-certs");
    fs::create_dir(&certs).unwrap();
    fs::write(
        &path,
        format!(
            r#"
        state_dir = "{}";
        tls {{ store {{ type = file; dir = "{}"; age_encrypt = true; }} }}
    "#,
            dir.path().join("absent-state").display(),
            certs.display()
        ),
    )
    .unwrap();
    let result = cli(dir.path(), &["doctor", "-c", path_arg, "--json"]);
    assert!(
        !result.status.success(),
        "encrypted store without an identity must not be initialized"
    );
    assert_eq!(fs::read_dir(certs).unwrap().count(), 0);
    assert!(!dir.path().join("absent-state").exists());
}

async fn backend(body: &'static str) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(get(move || async move { body })),
        )
        .await
        .unwrap();
    });
    (address, task)
}

async fn remote(dir: &Path, base: &str, args: &[&str]) -> Value {
    let output = tokio::process::Command::new(BIN)
        .current_dir(dir)
        .args(["--admin-url", base, "--token", TOKEN, "--json"])
        .args(args)
        .output()
        .await
        .unwrap();
    parsed(&output, 0)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One transaction sequence against one real child daemon.
async fn serve_remote_control_blue_green_rollback_audit_and_sigterm() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    let (blue, blue_task) = backend("blue").await;
    let (green, green_task) = backend("green").await;
    let config = format!(
        r#"
        state_dir = "{}";
        tls {{ store {{ type = memory; }} }}
        listeners "http" {{ bind = "127.0.0.1:0"; }}
        services "api" {{
            slots "blue" {{ weight = 100; upstreams = [{{ address = "{blue}"; }}]; }}
            slots "green" {{ weight = 0; upstreams = [{{ address = "{green}"; }}]; }}
        }}
        routes "api" {{ service = api; }}
        admin {{ enabled = true; bind = "127.0.0.1:0"; bearer_tokens = ["{TOKEN}"]; }}
        dashboard {{ enabled = true; }}
    "#,
        dir.path().join("state").display()
    );
    fs::write(dir.path().join("live.ucl"), config).unwrap();
    let mut child = tokio::process::Command::new(BIN)
        .current_dir(dir.path())
        .args(["serve", "-c", "live.ucl", "--log-level", "warn", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    let line = tokio::time::timeout(Duration::from_secs(15), stdout.next_line())
        .await
        .unwrap()
        .unwrap()
        .expect("startup JSON");
    let startup: Value = serde_json::from_str(&line).unwrap();
    let base = startup["admin_url"].as_str().unwrap();
    let proxy = format!(
        "http://{}",
        startup["listeners"][0]["bind"].as_str().unwrap()
    );
    assert!(startup["revision_id"].is_string());
    assert!(startup["dashboard_url"].as_str().unwrap().ends_with("/ui"));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_eq!(
        http.get(format!("{base}/ui/"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/status"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert!(remote(dir.path(), base, &["status"]).await["metrics"].is_object());
    assert_ne!(
        remote(dir.path(), base, &["route", "list"])
            .await
            .as_array()
            .unwrap()
            .as_slice(),
        Vec::<Value>::new().as_slice()
    );
    assert_ne!(
        remote(dir.path(), base, &["deploy", "list"])
            .await
            .as_array()
            .unwrap()
            .as_slice(),
        Vec::<Value>::new().as_slice()
    );
    assert_eq!(
        http.get(&proxy).send().await.unwrap().text().await.unwrap(),
        "blue"
    );
    remote(
        dir.path(),
        base,
        &[
            "deploy", "promote", "api", "--slot", "green", "--reason", "WU9",
        ],
    )
    .await;
    support::until(|| async {
        http.get(&proxy).send().await.unwrap().text().await.unwrap() == "green"
    })
    .await;
    let explanation = remote(dir.path(), base, &["explain"]).await;
    assert_eq!(explanation["effective_slot"], "green", "{explanation}");
    remote(dir.path(), base, &["deploy", "rollback", "api"]).await;
    support::until(|| async {
        http.get(&proxy).send().await.unwrap().text().await.unwrap() == "blue"
    })
    .await;
    let history = remote(
        dir.path(),
        base,
        &["deploy", "history", "--service", "api", "--limit", "20"],
    )
    .await;
    assert!(history.as_array().unwrap().len() >= 2);
    let staged = green.to_string();
    remote(
        dir.path(),
        base,
        &[
            "deploy",
            "stage",
            "api",
            "--slot",
            "canary",
            "--upstream",
            &staged,
            "--reason",
            "stage",
        ],
    )
    .await;
    remote(
        dir.path(),
        base,
        &[
            "deploy", "shift", "api", "--weight", "blue=90", "--weight", "green=10", "--force",
        ],
    )
    .await;
    remote(dir.path(), base, &["deploy", "rollback", "api"]).await;
    assert!(remote(dir.path(), base, &["cert", "list"]).await.is_array());
    remote(
        dir.path(),
        base,
        &["cert", "self-signed", "localhost", "--days", "10"],
    )
    .await;
    assert_eq!(
        remote(dir.path(), base, &["cert", "list"])
            .await
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let disabled = tokio::process::Command::new(BIN)
        .current_dir(dir.path())
        .args([
            "--admin-url",
            base,
            "--token",
            TOKEN,
            "--json",
            "cert",
            "renew",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        parsed(&disabled, 1)["error"]
            .as_str()
            .unwrap()
            .contains("ACME")
    );
    let config = remote(dir.path(), base, &["config", "show"]).await;
    assert!(!config.to_string().contains(TOKEN));
    let reloaded = remote(dir.path(), base, &["config", "reload"]).await;
    remote(
        dir.path(),
        base,
        &[
            "config",
            "rollback",
            reloaded["revision_id"].as_str().unwrap(),
            "--reason",
            "test",
        ],
    )
    .await;
    let audit = remote(
        dir.path(),
        base,
        &["audit", "--limit", "50", "--prefix", "admin."],
    )
    .await;
    assert_eq!(audit["chain_valid"], true);
    assert_ne!(
        audit["records"].as_array().unwrap().as_slice(),
        Vec::<Value>::new().as_slice()
    );
    #[cfg(unix)]
    {
        let pid = child.id().unwrap().to_string();
        assert!(
            Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success()
        );
        let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.code(), Some(0));
    }
    blue_task.abort();
    green_task.abort();
}

fn upstream(address: std::net::SocketAddr) -> UpstreamConfig {
    UpstreamConfig {
        address: address.to_string(),
        ..UpstreamConfig::default()
    }
}

async fn echo() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"PING");
                stream.write_all(b"PONG").await.unwrap();
            });
        }
    });
    (address, task)
}

async fn tls(stream: TcpStream, root: &[u8]) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(root.to_vec()))
        .unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap()
}

async fn ping(stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin)) {
    stream.write_all(b"PING").await.unwrap();
    let mut response = [0; 4];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"PONG");
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Assert all protocols share exactly one running runtime.
async fn combined_acme_https_postgres_mysql_redis_logs_and_metrics() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    let (http_backend, http_task) = backend("l7-ok").await;
    let (echo_backend, echo_task) = echo().await;
    let (mysql_backend, mysql_task) = support::mysql_backend().await;
    let mock = support::MockAcme::start().await;
    let mut config = VaelwayConfig {
        state_dir: dir.path().join("state"),
        ..VaelwayConfig::default()
    };
    config.tls.store = CertStoreConfig::File {
        dir: dir.path().join("certs"),
        age_encrypt: false,
        age_recipient: None,
        age_identity_file: None,
    };
    config.admin.enabled = true;
    config.admin.bind = "127.0.0.1:0".parse().unwrap();
    config
        .admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));
    for (name, protocol) in [
        ("http", ListenerProtocol::Http),
        ("https", ListenerProtocol::Https),
        ("pg", ListenerProtocol::Tcp),
        ("mysql", ListenerProtocol::Tcp),
        ("redis", ListenerProtocol::Tcp),
    ] {
        // Distinct IPs allow port zero without tripping duplicate-bind validation.
        let octet = config.listeners.len() + 1;
        config.listeners.insert(
            name.into(),
            ListenerConfig {
                bind: format!("127.0.0.{octet}:0").parse().unwrap(),
                protocol,
                tls: protocol == ListenerProtocol::Https,
                ..ListenerConfig::default()
            },
        );
    }
    config.services.insert(
        "api".into(),
        vaelway_core::config::ServiceConfig {
            upstreams: vec![upstream(http_backend)],
            ..vaelway_core::config::ServiceConfig::default()
        },
    );
    config.routes.insert(
        "api".into(),
        vaelway_core::config::HttpRouteConfig::for_service("api"),
    );
    for (name, mode, backend) in [
        ("pg", TcpTlsMode::Postgres, echo_backend),
        ("mysql", TcpTlsMode::Mysql, mysql_backend),
        ("redis", TcpTlsMode::Redis, echo_backend),
    ] {
        config.tcp_services.insert(
            name.into(),
            TcpServiceConfig {
                listener: name.into(),
                mode,
                upstreams: vec![upstream(backend)],
                ..TcpServiceConfig::default()
            },
        );
    }
    config.acme.enabled = true;
    config.acme.email = Some("wu9@example.test".into());
    config.acme.agree_tos = true;
    config.acme.directory_url = format!("{}/directory", mock.base);
    config.observability.access_log.enabled = true;
    config.observability.access_log.path = dir.path().join("logs/access.log");
    config.observability.access_log.rotation = LogRotation::Hourly;
    config.observability.error_log.enabled = true;
    config.observability.error_log.path = dir.path().join("errors/error.log");
    config.observability.error_log.rotation = LogRotation::Hourly;
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(config),
        init_global_logging: true,
        ..RuntimeOptions::default()
    })
    .await
    .unwrap();
    let address = |name: &str| {
        running
            .listeners()
            .iter()
            .find(|listener| listener.name == name)
            .unwrap()
            .bind
    };
    mock.set_challenge(address("http"));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let admin = format!("http://{}", running.admin_addr().unwrap());
    remote(dir.path(), &admin, &["cert", "issue", "localhost"]).await;
    assert!(mock.validated());
    remote(dir.path(), &admin, &["cert", "renew", "--force"]).await;
    let store = FileCertificateStore::open(dir.path().join("certs")).unwrap();
    let certs = store.list().await.unwrap();
    assert!(
        certs
            .iter()
            .any(|cert| cert.source == vaelway_core::traits::CertSource::AcmeHttp01)
    );
    let root = mock.root_der();
    let https = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .add_root_certificate(reqwest::Certificate::from_der(root).unwrap())
        .resolve("localhost", address("https"))
        .build()
        .unwrap();
    assert_eq!(
        https
            .get(format!("https://localhost:{}/", address("https").port()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "l7-ok"
    );
    assert_eq!(
        http.get(format!("http://{}/", address("http")))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "l7-ok"
    );
    let mut postgres = TcpStream::connect(address("pg")).await.unwrap();
    postgres
        .write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
        .await
        .unwrap();
    assert_eq!(postgres.read_u8().await.unwrap(), b'S');
    ping(&mut tls(postgres, root).await).await;
    ping(&mut tls(TcpStream::connect(address("redis")).await.unwrap(), root).await).await;
    let mut mysql = TcpStream::connect(address("mysql")).await.unwrap();
    let (sequence, hello) = support::read_packet(&mut mysql).await;
    assert_eq!(sequence, 0);
    assert_eq!(hello[0], 10);
    let mut request = vec![0; 32];
    request[..4].copy_from_slice(&0x0800_u32.to_le_bytes());
    support::write_packet(&mut mysql, 1, &request).await;
    let mut mysql = tls(mysql, root).await;
    request.extend(b"user\0");
    support::write_packet(&mut mysql, 2, &request).await;
    let (sequence, body) = support::read_packet(&mut mysql).await;
    assert_eq!(sequence, 3);
    assert_eq!(body[0], 0);
    support::write_packet(&mut mysql, 0, b"\x03SELECT 1").await;
    assert_eq!(
        support::read_packet(&mut mysql).await,
        (1, b"result".to_vec())
    );
    drop(mysql);
    mysql_task.await.unwrap();
    let metrics = http
        .get(format!("{admin}/metrics"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for metric in [
        "vaelway_http_requests_total",
        "vaelway_tcp_connections_total",
    ] {
        assert!(
            metrics.lines().any(|line| line.starts_with(metric)
                && line
                    .split_whitespace()
                    .last()
                    .unwrap()
                    .parse::<f64>()
                    .is_ok_and(|value| value > 0.0)),
            "{metric}: {metrics}"
        );
    }
    tracing::error!("WU9 file error log verification");
    running.shutdown().await.unwrap();
    let logs = fs::read_dir(dir.path().join("logs"))
        .unwrap()
        .map(|file| fs::read_to_string(file.unwrap().path()).unwrap())
        .collect::<String>();
    let records: Vec<Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(records.iter().any(|record| record["method"] == "GET"
        && record["trace_id"].as_str().is_some_and(|id| id.len() == 32)));
    let errors = fs::read_dir(dir.path().join("errors"))
        .unwrap()
        .map(|file| fs::read_to_string(file.unwrap().path()).unwrap())
        .collect::<String>();
    assert!(errors.lines().any(
        |line| serde_json::from_str::<Value>(line).is_ok_and(|entry| {
            entry
                .to_string()
                .contains("WU9 file error log verification")
        })
    ));
    http_task.abort();
    echo_task.abort();
}

fn write_ip_list_cli_fixture(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let state_dir = dir.join("state");
    let ip_lists_dir = state_dir.join("ip_lists");
    fs::create_dir_all(&ip_lists_dir).unwrap();

    let allow_file = dir.join("allow.txt");
    fs::write(&allow_file, "198.51.100.0/24\n").unwrap();

    let stale_lkg = serde_json::json!({
        "version": 1,
        "etag": "\"v1\"",
        "last_modified": null,
        "fetched_at": 100,
        "cidrs": ["203.0.113.5/32"]
    });
    fs::write(
        ip_lists_dir.join("remote_bans.lkg.json"),
        serde_json::to_vec(&stale_lkg).unwrap(),
    )
    .unwrap();

    let api_bans = serde_json::json!({
        "version": 1,
        "entries": [{
            "cidr": "198.51.100.99/32",
            "added_at": 100,
            "expires_at": null,
            "reason": "abuse"
        }]
    });
    fs::write(
        ip_lists_dir.join("api_bans.api.json"),
        serde_json::to_vec(&api_bans).unwrap(),
    )
    .unwrap();

    let cfg_path = dir.join("vaelway.json");
    let cfg = serde_json::json!({
        "state_dir": state_dir,
        "listeners": { "http": { "bind": "127.0.0.1:0", "protocol": "http" } },
        "ip_lists": {
            "static_allow": { "source": "inline", "cidrs": ["10.0.0.0/8"] },
            "file_allow": { "source": "file", "path": allow_file },
            "remote_bans": {
                "source": "http",
                "url": "https://lists.example.org/bans.txt",
                "max_stale": "1h"
            },
            "api_bans": { "source": "api" }
        },
        "security": {
            "ip_filter": { "deny_lists": ["remote_bans", "api_bans"] }
        },
        "services": {
            "app": { "upstreams": [{ "address": "127.0.0.1:9000" }] }
        },
        "routes": {
            "app": {
                "hosts": ["app.example.com"],
                "paths": ["/", "/{*rest}"],
                "service": "app",
                "ip_filter": { "allow_lists": ["static_allow", "file_allow"] }
            }
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    (cfg_path, allow_file)
}

#[test]
fn cli_explain_client_ip_evaluates_all_list_sources() {
    let dir = TempDir::new().unwrap();
    let (cfg_path, _) = write_ip_list_cli_fixture(dir.path());
    let cfg_arg = cfg_path.to_str().unwrap();

    let ok = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                cfg_arg,
                "--host",
                "app.example.com",
                "--client-ip",
                "198.51.100.42",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(ok["ip_filter"]["global"]["allowed"], true);
    assert_eq!(ok["ip_filter"]["route"]["allowed"], true);

    let denied_lkg = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                cfg_arg,
                "--host",
                "app.example.com",
                "--client-ip",
                "203.0.113.5",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(denied_lkg["ip_filter"]["global"]["allowed"], false);
    assert_eq!(
        denied_lkg["ip_filter"]["global"]["denied_by"],
        "remote_bans"
    );

    let denied_api = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                cfg_arg,
                "--host",
                "app.example.com",
                "--client-ip",
                "198.51.100.99",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(denied_api["ip_filter"]["global"]["allowed"], false);
    assert_eq!(denied_api["ip_filter"]["global"]["denied_by"], "api_bans");

    let human = cli(
        dir.path(),
        &[
            "explain",
            "-c",
            cfg_arg,
            "--host",
            "app.example.com",
            "--client-ip",
            "198.51.100.42",
        ],
    );
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("ip_filter:"), "{stdout}");
}

#[test]
fn cli_explain_rejects_undersized_or_wrong_url_lkg() {
    for (cached_url, min_entries, warning) in [
        ("https://lists.example.org/bans.txt", 2, "below min_entries"),
        ("https://lists.example.org/old.txt", 0, "different URL"),
    ] {
        let dir = TempDir::new().unwrap();
        let (cfg_path, _) = write_ip_list_cli_fixture(dir.path());
        let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
        cfg["ip_lists"]["remote_bans"]["min_entries"] = serde_json::json!(min_entries);
        fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let lkg_path = dir.path().join("state/ip_lists/remote_bans.lkg.json");
        let mut lkg: Value = serde_json::from_slice(&fs::read(&lkg_path).unwrap()).unwrap();
        lkg["url"] = serde_json::json!(cached_url);
        fs::write(lkg_path, serde_json::to_vec(&lkg).unwrap()).unwrap();
        let report = parsed(
            &cli(
                dir.path(),
                &[
                    "explain",
                    "-c",
                    cfg_path.to_str().unwrap(),
                    "--host",
                    "app.example.com",
                    "--client-ip",
                    "203.0.113.5",
                    "--json",
                ],
            ),
            0,
        );
        assert_eq!(report["ip_filter"]["global"]["allowed"], true);
        assert!(
            report["ip_filter"]["warnings"]
                .to_string()
                .contains(warning),
            "{report}"
        );
    }
}

#[test]
fn cli_doctor_checks_file_and_lkg_ip_lists() {
    let dir = TempDir::new().unwrap();
    let (cfg_path, allow_file) = write_ip_list_cli_fixture(dir.path());
    let cfg_arg = cfg_path.to_str().unwrap();

    let doctor_ok = parsed(&cli(dir.path(), &["doctor", "-c", cfg_arg, "--json"]), 0);
    let checks = doctor_ok["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["check"] == "ip_list.file_allow" && c["status"] == "pass"),
        "{checks:?}"
    );
    assert!(
        checks
            .iter()
            .any(|c| c["check"] == "ip_list.remote_bans" && c["status"] == "warn"),
        "{checks:?}"
    );

    fs::remove_file(&allow_file).unwrap();
    let doctor_fail = parsed(&cli(dir.path(), &["doctor", "-c", cfg_arg, "--json"]), 1);
    let fail_checks = doctor_fail["checks"].as_array().unwrap();
    assert!(
        fail_checks
            .iter()
            .any(|c| c["check"] == "ip_list.file_allow" && c["status"] == "fail"),
        "{fail_checks:?}"
    );
}

#[tokio::test]
async fn cli_ip_list_subcommands_against_live_runtime() {
    let dir = TempDir::new().unwrap();
    let list_file = dir.path().join("feed.txt");
    fs::write(&list_file, "198.51.100.1/32\n").unwrap();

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
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));
    cfg.ip_lists.insert(
        "bans".into(),
        vaelway_core::config::IpListConfig::Api {
            max_entries: 100,
            default_ttl: None,
            allow_catch_all: false,
        },
    );
    cfg.ip_lists.insert(
        "file_feed".into(),
        vaelway_core::config::IpListConfig::File {
            path: list_file.clone(),
            poll_interval: vaelway_core::types::ConfigDuration::from_secs(60),
            max_entries: 100,
            min_entries: 1,
            allow_catch_all: false,
        },
    );

    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", running.admin_addr().unwrap());

    let lists = remote(dir.path(), &base, &["ip-list", "list"]).await;
    assert_eq!(lists.as_array().unwrap().len(), 2);

    let banned = remote(
        dir.path(),
        &base,
        &[
            "ip-list",
            "ban",
            "bans",
            "203.0.113.10",
            "--ttl",
            "10m",
            "--reason",
            "cli-test",
        ],
    )
    .await;
    assert_eq!(banned["cidr"], "203.0.113.10/32");
    assert_eq!(banned["reason"], "cli-test");

    let entries = remote(
        dir.path(),
        &base,
        &[
            "ip-list", "entries", "bans", "--offset", "0", "--limit", "10",
        ],
    )
    .await;
    assert_eq!(entries["total"], 1);
    assert_eq!(entries["entries"][0]["cidr"], "203.0.113.10/32");

    fs::write(&list_file, "198.51.100.1/32\n198.51.100.2/32\n").unwrap();
    let refreshed = remote(dir.path(), &base, &["ip-list", "refresh", "file_feed"]).await;
    assert_eq!(refreshed["entries"], 2);

    let unbanned = remote(
        dir.path(),
        &base,
        &["ip-list", "unban", "bans", "203.0.113.10/32"],
    )
    .await;
    assert_eq!(unbanned["ok"], true);

    running.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_live_explain_succeeds_with_redacted_http_ip_list_headers() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();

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
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));

    let mut headers = std::collections::BTreeMap::new();
    headers.insert(
        "Authorization".to_owned(),
        vaelway_core::types::SecretString::new("Bearer top-secret-feed-token"),
    );
    cfg.ip_lists.insert(
        "remote_feed".into(),
        vaelway_core::config::IpListConfig::Http {
            url: "https://feeds.example.invalid/list.txt".to_owned(),
            interval: vaelway_core::types::ConfigDuration::from_secs(3600),
            timeout: vaelway_core::types::ConfigDuration::from_secs(1),
            headers,
            allow_insecure_http: false,
            allow_private_ips: false,
            max_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1024 * 1024),
            max_entries: 100,
            min_entries: 1,
            max_stale: vaelway_core::types::ConfigDuration::from_secs(3600),
            allow_catch_all: false,
        },
    );

    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", running.admin_addr().unwrap());

    let explanation = remote(dir.path(), &base, &["explain"]).await;
    assert_eq!(explanation["ok"], true, "{explanation}");
    assert_eq!(explanation["source"], "live", "{explanation}");

    running.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_live_explain_succeeds_with_redacted_dns_hook_secrets() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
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
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));
    cfg.acme.enabled = true;
    cfg.acme.agree_tos = true;
    cfg.acme.email = Some("ops@example.com".to_owned());
    cfg.acme.challenge = vaelway_core::config::AcmeChallengeType::Dns01;
    cfg.acme.dns = Some(
        serde_json::from_value(serde_json::json!({
            "provider":"httpreq","endpoint":"https://hooks.example.com/dns",
            "auth_token":"Bearer hook-secret","username":"hook-user","password":"hook-pass",
            "headers":{"X-API-Key":"hook-key-secret"}
        }))
        .unwrap(),
    );
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", running.admin_addr().unwrap());
    let explanation = remote(dir.path(), &base, &["explain"]).await;
    assert_eq!(explanation["ok"], true, "{explanation}");
    assert_eq!(explanation["source"], "live", "{explanation}");
    running.shutdown().await.unwrap();

    // Exec env secrets follow the same live-explain path.
    let dir = TempDir::new().unwrap();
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
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));
    cfg.acme.enabled = true;
    cfg.acme.agree_tos = true;
    cfg.acme.email = Some("ops@example.com".to_owned());
    cfg.acme.challenge = vaelway_core::config::AcmeChallengeType::Dns01;
    cfg.acme.dns = Some(
        serde_json::from_value(serde_json::json!({
            "provider":"exec","program":"/usr/local/bin/dns-hook",
            "env":{"HOOK_TOKEN":"exec-secret-token"}
        }))
        .unwrap(),
    );
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", running.admin_addr().unwrap());
    let explanation = remote(dir.path(), &base, &["explain"]).await;
    assert_eq!(explanation["ok"], true, "{explanation}");
    assert_eq!(explanation["source"], "live", "{explanation}");
    running.shutdown().await.unwrap();
}

#[test]
fn cli_explain_includes_cors_policy() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("cors.json"),
        serde_json::json!({
            "services": {"app": {"upstreams": [{"address": "127.0.0.1:9000"}]}},
            "routes": {
                "api": {
                    "hosts": ["api.example.com"],
                    "paths": ["/api"],
                    "service": "app",
                    "cors": {
                        "allow_origins": ["https://*.example.com"],
                        "allow_credentials": true,
                        "max_age": "1h"
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let explain = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                "cors.json",
                "--host",
                "api.example.com",
                "--path",
                "/api",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(explain["middleware"]["cors"]["enabled"], true);
    assert_eq!(
        explain["middleware"]["cors"]["allow_origins"],
        serde_json::json!(["https://*.example.com"])
    );
    assert_eq!(explain["middleware"]["cors"]["allow_credentials"], true);

    let human = cli(
        dir.path(),
        &[
            "explain",
            "-c",
            "cors.json",
            "--host",
            "api.example.com",
            "--path",
            "/api",
        ],
    );
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("cors:"), "{stdout}");
    assert!(stdout.contains("https://*.example.com"), "{stdout}");
}

#[test]
fn cli_explain_includes_mirror_policy() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("mirror.json"),
        serde_json::json!({
            "services": {
                "app": {
                    "slots": {
                        "blue": {"weight": 100, "upstreams": [{"address": "127.0.0.1:9000"}]},
                        "green": {"weight": 0, "upstreams": [{"address": "127.0.0.1:9001"}]}
                    }
                }
            },
            "routes": {
                "api": {
                    "hosts": ["api.example.com"],
                    "paths": ["/api"],
                    "service": "app",
                    "mirror": {
                        "service": "app",
                        "slot": "green",
                        "percentage": 25.0,
                        "timeout": "500ms",
                        "max_body_bytes": "64kib",
                        "max_in_flight": 8,
                        "strip_headers": ["Authorization", "Cookie"]
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let args = [
        "explain",
        "-c",
        "mirror.json",
        "--host",
        "api.example.com",
        "--path",
        "/api",
    ];
    let mut json_args = args.to_vec();
    json_args.push("--json");
    let explain = parsed(&cli(dir.path(), &json_args), 0);
    assert_eq!(explain["matched_route"], "api", "{explain}");
    assert_eq!(explain["mirror"]["service"], "app");
    assert_eq!(explain["mirror"]["slot"], "green");
    assert_eq!(explain["mirror"]["percentage"], 25.0);
    assert_eq!(explain["mirror"]["timeout"], "500ms");
    assert_eq!(explain["mirror"]["max_body_bytes"], "64kib");
    assert_eq!(explain["mirror"]["max_in_flight"], 8);
    assert_eq!(
        explain["mirror"]["strip_headers"],
        serde_json::json!(["Authorization", "Cookie"])
    );
    assert_eq!(explain["middleware"]["mirror"]["service"], "app");

    let human = cli(dir.path(), &args);
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("mirror:"), "{stdout}");
    assert!(stdout.contains("green"), "{stdout}");
}

#[test]
fn cli_explain_and_doctor_support_file_server() {
    let dir = TempDir::new().unwrap();
    let static_root = dir.path().join("public");
    fs::create_dir(&static_root).unwrap();
    fs::write(static_root.join("index.html"), "<h1>ok</h1>").unwrap();
    let cfg_path = dir.path().join("static.json");

    let write_cfg = |root: &std::path::Path, fallback: Option<&str>| {
        fs::write(
            &cfg_path,
            serde_json::json!({
                "state_dir": dir.path().join("state"),
                "routes": {
                    "web": {
                        "hosts": ["static.example.com"],
                        "paths": ["/{*rest}"],
                        "file_server": {
                            "root": root,
                            "fallback": fallback
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    };

    write_cfg(&static_root, Some("index.html"));
    let cfg_arg = cfg_path.to_str().unwrap();

    let explain = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                cfg_arg,
                "--host",
                "static.example.com",
                "--path",
                "/app/settings",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(explain["matched_route"], "web");
    assert!(explain["service"].is_null(), "{explain}");
    assert_eq!(
        explain["file_server"]["root"],
        static_root.to_str().unwrap()
    );
    assert_eq!(explain["file_server"]["fallback"], "index.html");

    let doctor_ok = parsed(&cli(dir.path(), &["doctor", "-c", cfg_arg, "--json"]), 0);
    let checks = doctor_ok["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["check"] == "file_server.web.root" && c["status"] == "pass"),
        "{doctor_ok}"
    );
    assert!(
        checks
            .iter()
            .any(|c| c["check"] == "file_server.web.fallback" && c["status"] == "pass"),
        "{doctor_ok}"
    );

    // Missing fallback fails doctor.
    write_cfg(&static_root, Some("missing.html"));
    let doctor_bad_fb = parsed(&cli(dir.path(), &["doctor", "-c", cfg_arg, "--json"]), 1);
    assert!(
        doctor_bad_fb["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "file_server.web.fallback" && c["status"] == "fail"),
        "{doctor_bad_fb}"
    );

    // Missing root fails doctor.
    write_cfg(&dir.path().join("missing-root"), None);
    let doctor_bad_root = parsed(&cli(dir.path(), &["doctor", "-c", cfg_arg, "--json"]), 1);
    assert!(
        doctor_bad_root["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "file_server.web.root" && c["status"] == "fail"),
        "{doctor_bad_root}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_live_explain_succeeds_with_redacted_admin_secrets() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new().unwrap();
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
    cfg.admin.enabled = true;
    cfg.admin.bind = "127.0.0.1:0".parse().unwrap();
    cfg.admin
        .bearer_tokens
        .push(vaelway_core::types::SecretString::new(TOKEN));
    cfg.admin.users = vec![vaelway_core::config::AdminUserConfig {
        username: "admin".to_owned(),
        password_hash: vaelway_core::types::SecretString::new(
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGg",
        ),
        roles: vec!["admin".to_owned()],
    }];
    cfg.admin.session_secret = Some(vaelway_core::types::SecretString::new(
        "a-long-session-secret-value",
    ));
    cfg.admin.trusted_proxy = Some(vaelway_core::config::TrustedProxyAuthConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        shared_secret_header: Some("X-Proxy-Secret".to_owned()),
        shared_secret: Some(vaelway_core::types::SecretString::new(
            "proxy-shared-secret",
        )),
        ..vaelway_core::config::TrustedProxyAuthConfig::default()
    });
    let running = VaelwayRuntime::start(RuntimeOptions {
        initial_config: Some(cfg),
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", running.admin_addr().unwrap());
    let explanation = remote(dir.path(), &base, &["explain"]).await;
    assert_eq!(explanation["ok"], true, "{explanation}");
    assert_eq!(explanation["source"], "live", "{explanation}");
    running.shutdown().await.unwrap();
}

#[test]
fn doctor_warns_disabled_on_demand_and_oidc_and_explain_reports_disabled_oidc() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("state");
    let config = serde_json::json!({
        "state_dir": state,
        "tls": {"store": {"type": "memory"}},
        "listeners": {"http": {"bind": "127.0.0.1:18081", "protocol": "http"}},
        "services": {"app": {"upstreams": [{"address": "127.0.0.1:9000"}]}},
        "routes": {"app": {"paths": ["/app"], "service": "app", "oidc": {"enabled": false}}},
        "acme": {"on_demand": {"enabled": false}},
        "admin": {"oidc": {"enabled": false}}
    });
    fs::write(dir.path().join("cfg.json"), config.to_string()).unwrap();
    let doctor = parsed(&cli(dir.path(), &["doctor", "-c", "cfg.json", "--json"]), 0);
    let checks = doctor["checks"].as_array().unwrap();
    let has_warn = |name: &str| {
        checks
            .iter()
            .any(|c| c["check"] == name && c["status"] == "warn")
    };
    assert!(has_warn("acme.on_demand"), "{doctor}");
    assert!(has_warn("route.app.oidc"), "{doctor}");
    assert!(has_warn("admin.oidc"), "{doctor}");

    let explain = parsed(
        &cli(
            dir.path(),
            &[
                "explain",
                "-c",
                "cfg.json",
                "--host",
                "example.com",
                "--path",
                "/app",
                "--json",
            ],
        ),
        0,
    );
    assert_eq!(explain["matched_route"], "app", "{explain}");
    assert_eq!(explain["middleware"]["oidc"], false, "{explain}");
}
