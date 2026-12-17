//! Integration tests for the admin REST API, auth, audit, and dashboard.
#![allow(deprecated)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use vaelway_admin::external::serde_json::{self, Value, json};
use vaelway_admin::external::time::OffsetDateTime;
use vaelway_admin::external::tokio;
use vaelway_admin::external::tokio::sync::watch;
use vaelway_admin::external::vaelway_core::config::{
    AdminConfig, DashboardConfig, JwtAuthConfig, ListenerConfig, ListenerProtocol, ServiceConfig,
    SlotConfig, TcpServiceConfig, TcpTlsMode, UpstreamConfig, VaelwayConfig,
};
use vaelway_admin::external::vaelway_core::error::VaelwayError;
use vaelway_admin::external::vaelway_core::traits::{
    AcmeAdminController, CertMetadata, CertSource, CertStoreEvent, CertificateStore,
    ListenerStatus, ProviderHealth, ProxyRuntimeStatus, ProxyStatusProvider, RevisionKind,
    RuntimeControl, ServiceHealthReport, SlotHealthChecker, SlotHealthSummary, SlotStatusReport,
    UpstreamHealthReport,
};
use vaelway_admin::external::vaelway_core::types::SecretString;
use vaelway_admin::external::vaelway_deploy::DeploymentManager;
use vaelway_admin::external::vaelway_observability::{PrometheusRecorder, VaelwayAuditLog};
use vaelway_admin::{AdminDependencies, AdminServer, AdminState};

#[tokio::test]
async fn healthz_and_readyz() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let health = harness.get("/healthz").await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json["status"], "ok");

    let not_ready = harness.get("/readyz").await;
    assert_eq!(not_ready.status, 503);
    assert_eq!(not_ready.json["status"], "not_ready");

    harness.ready.store(true, Ordering::Relaxed);
    let ready = harness.get("/readyz").await;
    assert_eq!(ready.status, 200);
    assert_eq!(ready.json["status"], "ready");
    harness.shutdown().await;
}

#[tokio::test]
async fn metrics_and_openapi() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let metrics = harness.raw("/metrics", None).await;
    assert_eq!(metrics.status, 200);
    let content_type = metrics.content_type;
    assert!(
        content_type.contains("text/plain") && content_type.contains("version=0.0.4"),
        "{content_type}"
    );

    let spec = harness.get("/api/v1/openapi.json").await;
    assert_eq!(spec.status, 200);
    assert_eq!(spec.json["openapi"], "3.1.0");
    let paths = spec.json["paths"].as_object().expect("paths");
    for path in vaelway_admin::DOCUMENTED_PATHS {
        assert!(paths.contains_key(*path), "missing {path}");
    }
    assert!(spec.json["components"]["securitySchemes"]["bearerAuth"].is_object());
    assert!(spec.json["components"]["securitySchemes"]["apiKeyAuth"].is_object());
    harness.shutdown().await;
}

#[tokio::test]
async fn bearer_auth_accepts_only_the_configured_token() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let admin = AdminConfig {
        enabled: true,
        bearer_tokens: vec![SecretString::new("correct-token")],
        ..AdminConfig::default()
    };
    let harness = Harness::start(
        false,
        admin,
        DashboardConfig {
            enabled: false,
            ..DashboardConfig::default()
        },
    )
    .await;

    let missing = harness.get("/api/v1/status").await;
    assert_eq!(missing.status, 401);
    assert_eq!(missing.json["error"]["code"], "unauthorized");

    let wrong = harness.authed("/api/v1/status", "nope").await;
    assert_eq!(wrong.status, 401);

    let ok = harness.authed("/api/v1/status", "correct-token").await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.json["version"], vaelway_admin::VERSION);

    let api_key = harness
        .request(
            "GET",
            "/api/v1/status",
            None,
            Some(("x-api-key", "correct-token")),
            None,
        )
        .await;
    assert_eq!(api_key.status, 200);
    harness.shutdown().await;
}

#[tokio::test]
async fn ed25519_jwt_auth_verifies_a_real_signature() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let jwks = jwks_json(&signing_key);
    let admin = AdminConfig {
        enabled: true,
        jwt: Some(JwtAuthConfig {
            jwks_json: Some(jwks),
            issuer: Some("https://auth.vaelway.test".to_owned()),
            audience: Some("vaelway-admin".to_owned()),
            required_scopes: vec!["admin".to_owned()],
            ..JwtAuthConfig::default()
        }),
        ..AdminConfig::default()
    };
    let harness = Harness::start(
        false,
        admin,
        DashboardConfig {
            enabled: false,
            ..DashboardConfig::default()
        },
    )
    .await;
    let missing = harness.get("/api/v1/status").await;
    assert_eq!(missing.status, 401);
    assert_eq!(harness.get("/metrics").await.status, 401);

    let token = sign_jwt(
        &signing_key,
        "user-123",
        "https://auth.vaelway.test",
        "vaelway-admin",
        "admin",
    );
    let ok = harness.authed("/api/v1/status", &token).await;
    assert_eq!(ok.status, 200);

    let mut tampered = token.clone();
    tampered.pop();
    tampered.push('A');
    let bad = harness.authed("/api/v1/status", &tampered).await;
    assert_eq!(bad.status, 401);

    let narrow = sign_jwt(
        &signing_key,
        "user-123",
        "https://auth.vaelway.test",
        "vaelway-admin",
        "read",
    );
    let forbidden = harness
        .request(
            "POST",
            "/api/v1/config/reload",
            Some(&narrow),
            None,
            Some("{}".to_owned()),
        )
        .await;
    assert_eq!(forbidden.status, 403);
    assert_eq!(forbidden.json["error"]["code"], "forbidden");
    harness.shutdown().await;
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "live JWKS fixture plus assertions")]
async fn rs256_and_es256_jwt_auth_via_live_jwks_url() {
    use std::io::{Read as _, Write as _};

    use rsa::traits::PublicKeyParts as _;
    use sha2::Sha256;

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    // RSA-2048 and P-256 test keys, served by a live JWKS URL on loopback.
    let (rsa_signer, rsa_jwk) = tokio::task::spawn_blocking(|| {
        let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pub_key = rsa::PublicKey::from(private.clone());
        let jwk = json!({
            "kty": "RSA", "kid": "rsa1", "alg": "RS256",
            "n": b64(&pub_key.n().to_be_bytes_trimmed_vartime()),
            "e": b64(&pub_key.e().to_be_bytes_trimmed_vartime())
        });
        (rsa::pkcs1v15::SigningKey::<Sha256>::new(private), jwk)
    })
    .await
    .unwrap();
    let es256 = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let point = es256.verifying_key().to_sec1_bytes();
    let ec_jwk = json!({
        "kty": "EC", "crv": "P-256", "kid": "ec1", "alg": "ES256",
        "x": b64(&point[1..33]), "y": b64(&point[33..65])
    });
    let jwks_body = json!({"keys": [rsa_jwk, ec_jwk]}).to_string();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let jwks_addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                jwks_body.len(),
                jwks_body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    let _ = rustls::crypto::ring::default_provider().install_default();
    let admin = AdminConfig {
        enabled: true,
        jwt: Some(JwtAuthConfig {
            jwks_url: Some(format!("http://{jwks_addr}/jwks.json")),
            allow_insecure_http: true,
            allow_private_ips: true,
            issuer: Some("https://auth.vaelway.test".to_owned()),
            audience: Some("vaelway-admin".to_owned()),
            required_scopes: vec!["admin".to_owned()],
            ..JwtAuthConfig::default()
        }),
        ..AdminConfig::default()
    };
    let harness = Harness::start(
        false,
        admin,
        DashboardConfig {
            enabled: false,
            ..DashboardConfig::default()
        },
    )
    .await;

    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "https://auth.vaelway.test",
            "sub": "user-123",
            "aud": "vaelway-admin",
            "exp": 2_000_000_000_i64,
            "iat": 1_700_000_000_i64,
            "scope": "admin"
        })
        .to_string(),
    );
    let rs_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"rsa1"}"#),
        payload
    );
    let rs_token = {
        use rsa::signature::{SignatureEncoding as _, Signer as _};
        format!(
            "{rs_input}.{}",
            URL_SAFE_NO_PAD.encode(rsa_signer.sign(rs_input.as_bytes()).to_vec())
        )
    };
    assert_eq!(
        harness.authed("/api/v1/status", &rs_token).await.status,
        200
    );

    let es_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"ec1"}"#),
        payload
    );
    let es_sig = <p256::ecdsa::SigningKey as p256::ecdsa::signature::Signer<
        p256::ecdsa::Signature,
    >>::sign(&es256, es_input.as_bytes());
    let es_token = format!("{es_input}.{}", URL_SAFE_NO_PAD.encode(es_sig.to_bytes()));
    assert_eq!(
        harness.authed("/api/v1/status", &es_token).await.status,
        200
    );

    let mut forged = rs_token.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'Q' } else { 'A' });
    assert_eq!(harness.authed("/api/v1/status", &forged).await.status, 401);
    harness.shutdown().await;
}

#[tokio::test]
async fn config_get_masks_secret_strings() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let body = harness.get("/api/v1/config").await;
    assert_eq!(body.status, 200);
    let rendered = body.json.to_string();
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("super-secret-token"));
    harness.shutdown().await;
}

#[tokio::test]
async fn config_put_resolves_only_secrets_and_reports_missing_variables() {
    // Isolate live environment tests without unsafe process-global mutation or test races.
    if std::env::var_os("VAELWAY_SECRET_ENV_TEST_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config_put_resolves_only_secrets_and_reports_missing_variables",
                "--nocapture",
            ])
            .env("VAELWAY_SECRET_ENV_TEST_CHILD", "1")
            .env("VAELWAY_TEST_CF_TOKEN", "live-cloudflare-secret")
            .env_remove("VAELWAY_TEST_MISSING_CF_TOKEN")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let mut body = serde_json::to_value(sample_config()).unwrap();
    body["acme"] = json!({
        "enabled":true,"agree_tos":true,"email":"ops@example.com","domains":["example.com"],
        "challenge":"dns-01","dns":{"provider":"cloudflare","api_token":"${VAELWAY_TEST_CF_TOKEN}"}
    });
    body["state_dir"] = json!("${VAELWAY_TEST_CF_TOKEN}");
    let applied = harness.send("PUT", "/api/v1/config", &body).await;
    assert_eq!(applied.status, 200, "{}", applied.json);
    {
        let mut live = harness.runtime.config.lock().unwrap();
        assert_eq!(
            live.acme.dns.as_mut().unwrap().provider.secrets_mut()[0]
                .1
                .expose(),
            "live-cloudflare-secret"
        );
    }
    let public = harness.get("/api/v1/config").await.json;
    assert_eq!(public["acme"]["dns"]["api_token"], "[REDACTED]");
    assert_eq!(public["state_dir"], "${VAELWAY_TEST_CF_TOKEN}");
    assert!(!public.to_string().contains("live-cloudflare-secret"));
    body["acme"]["dns"]["api_token"] = json!("${VAELWAY_TEST_MISSING_CF_TOKEN}");
    let rejected = harness.send("PUT", "/api/v1/config", &body).await;
    assert_eq!(rejected.status, 400, "{}", rejected.json);
    assert!(
        rejected
            .json
            .to_string()
            .contains("VAELWAY_TEST_MISSING_CF_TOKEN")
    );
    assert!(rejected.json.to_string().contains("acme.dns.api_token"));
    harness.shutdown().await;
}

#[tokio::test]
async fn disabled_dashboard_never_exempts_api_and_metrics_require_loopback_credentials() {
    let harness = Harness::start(
        false,
        AdminConfig {
            bearer_tokens: vec![SecretString::new("correct-token")],
            ..Default::default()
        },
        DashboardConfig {
            enabled: false,
            ..Default::default()
        },
    )
    .await;
    for path in ["/api/v1/config", "/api/v1/status", "/metrics"] {
        assert_eq!(harness.get(path).await.status, 401, "{path}");
        assert_eq!(
            harness.authed(path, "correct-token").await.status,
            200,
            "{path}"
        );
    }
    for path in [
        "/ui",
        "/ui/",
        "/ui/styles.css",
        "/ui/app.js",
        "/ui/api/v1/config",
    ] {
        assert_eq!(harness.get(path).await.status, 404, "{path}");
    }
    harness
        .runtime
        .config
        .lock()
        .unwrap()
        .observability
        .prometheus_enabled = false;
    assert_eq!(harness.get("/metrics").await.status, 404);
    assert_eq!(
        harness.authed("/metrics", "correct-token").await.status,
        404
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn redacted_get_edit_put_preserves_live_secret_and_revision_actor_is_authenticated() {
    let harness = Harness::start(
        true,
        AdminConfig {
            bearer_tokens: vec![SecretString::new("correct-token")],
            ..Default::default()
        },
        DashboardConfig::default(),
    )
    .await;
    let config = harness.authed("/api/v1/config", "correct-token").await;
    assert_eq!(config.json["admin"]["bearer_tokens"][0], "[REDACTED]");
    let response = harness
        .request(
            "PUT",
            "/api/v1/config",
            Some("correct-token"),
            None,
            Some(config.json.to_string()),
        )
        .await;
    assert_eq!(response.status, 200, "{}", response.json);
    assert_eq!(
        harness.runtime.config.lock().unwrap().admin.bearer_tokens[0].expose(),
        "super-secret-token"
    );
    let staged = harness.request("POST", "/api/v1/deployments/api/stage", Some("correct-token"), None,
        Some(json!({"slot":"green", "upstreams":[{"address":"127.0.0.1:9002"}], "actor":"forged-principal"}).to_string())).await;
    assert_eq!(staged.status, 200, "{}", staged.json);
    let revision = harness
        .runtime
        .deployments
        .ledger()
        .get_revision(staged.json["revision_id"].as_str().unwrap())
        .unwrap();
    assert_ne!(revision.actor, "forged-principal");
    let config_actor = harness
        .runtime
        .deployments
        .ledger()
        .get_revision(response.json["revision_id"].as_str().unwrap())
        .unwrap()
        .actor;
    assert_eq!(revision.actor, config_actor);
    harness.shutdown().await;
}

#[tokio::test]
async fn readiness_detects_dead_required_listener_and_openapi_response_contracts_are_flat() {
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    harness.ready.store(true, Ordering::Release);
    assert_eq!(harness.get("/readyz").await.status, 200);
    harness.listening.store(false, Ordering::Release);
    assert_eq!(harness.get("/readyz").await.status, 503);
    let spec = harness.get("/api/v1/openapi.json").await.json;
    for status in ["200", "503"] {
        let response = &spec["paths"]["/readyz"]["get"]["responses"][status];
        assert!(response["description"].is_string());
        assert!(response.get("200").is_none());
    }
    assert_eq!(
        spec["paths"]["/api/v1/schema/config"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["type"],
        "object"
    );
    for (path, method) in [
        ("/api/v1/config", "put"),
        ("/api/v1/deployments/{service}/stage", "post"),
        ("/api/v1/deployments/{service}/shift", "post"),
        ("/api/v1/deployments/{service}/promote", "post"),
    ] {
        assert_eq!(spec["paths"][path][method]["requestBody"]["required"], true);
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn blue_green_flow_revisions_and_config_rollback() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(true, AdminConfig::default(), DashboardConfig::default()).await;
    let stage = harness
        .send(
            "POST",
            "/api/v1/deployments/api/stage",
            &json!({
                "slot": "green",
                "upstreams": [{ "address": "127.0.0.1:9002", "weight": 1 }],
                "reason": "stage green"
            }),
        )
        .await;
    assert_eq!(stage.status, 200, "{}", stage.json);

    let blocked = harness
        .send(
            "POST",
            "/api/v1/deployments/api/promote",
            &json!({ "slot": "green", "force": false, "reason": "promote early" }),
        )
        .await;
    assert_eq!(blocked.status, 409, "{}", blocked.json);
    assert_eq!(blocked.json["error"]["code"], "health_gate");

    harness.healthy.store(true, Ordering::Relaxed);
    let promoted = harness
        .send(
            "POST",
            "/api/v1/deployments/api/promote",
            &json!({ "slot": "green", "force": false, "reason": "promote healthy" }),
        )
        .await;
    assert_eq!(promoted.status, 200, "{}", promoted.json);

    let rolled = harness
        .send(
            "POST",
            "/api/v1/deployments/api/rollback",
            &json!({ "reason": "manual rollback" }),
        )
        .await;
    assert_eq!(rolled.status, 200, "{}", rolled.json);

    let mut forwarded = sample_config();
    forwarded.state_dir = std::path::PathBuf::from("./rolled-forward");
    let applied = harness
        .send(
            "PUT",
            "/api/v1/config",
            &serde_json::to_value(&forwarded).expect("config json"),
        )
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json);
    assert_eq!(
        harness.get("/api/v1/config").await.json["state_dir"],
        "./rolled-forward"
    );

    let revisions = harness.get("/api/v1/revisions?service=api").await;
    assert_eq!(revisions.status, 200);
    let names = revisions.json.to_string();
    assert!(names.contains("service_stage"), "{names}");
    assert!(names.contains("service_promote"), "{names}");
    assert!(names.contains("service_rollback"), "{names}");

    let initial = harness.initial_revision.lock().expect("revision").clone();
    let config_rollback = harness
        .send(
            "POST",
            &format!("/api/v1/revisions/{initial}/rollback"),
            &json!({ "reason": "restore initial" }),
        )
        .await;
    assert_eq!(config_rollback.status, 200, "{}", config_rollback.json);
    let current = harness.get("/api/v1/config").await;
    assert_eq!(current.json["state_dir"], "./vaelway-state");
    harness.shutdown().await;
}

#[tokio::test]
async fn certificates_issue_renew_and_self_signed() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let issued = harness
        .send(
            "POST",
            "/api/v1/certs/self-signed",
            &json!({ "domains": ["app.example.com"], "days": 10 }),
        )
        .await;
    assert_eq!(issued.status, 200, "{}", issued.json);
    let days = issued.json["days_remaining"].as_i64().expect("days");
    assert!((8..=10).contains(&days), "{days}");

    let acme = harness
        .send(
            "POST",
            "/api/v1/certs/issue",
            &json!({ "domains": ["api.example.com"] }),
        )
        .await;
    assert_eq!(acme.status, 200, "{}", acme.json);

    let renewed = harness
        .send("POST", "/api/v1/certs/renew", &json!({ "force": true }))
        .await;
    assert_eq!(renewed.status, 200, "{}", renewed.json);

    let listed = harness.get("/api/v1/certs").await;
    assert_eq!(listed.status, 200);
    let text = listed.json.to_string();
    assert!(text.contains("app.example.com"), "{text}");
    assert!(text.contains("api.example.com"), "{text}");
    assert!(text.contains("days_remaining"), "{text}");
    harness.shutdown().await;
}

#[tokio::test]
async fn audit_chain_contains_mutations() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(true, AdminConfig::default(), DashboardConfig::default()).await;
    harness.healthy.store(true, Ordering::Relaxed);
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let staged = harness
        .request(
            "POST",
            "/api/v1/deployments/api/stage",
            None,
            Some(("traceparent", traceparent)),
            Some(
                json!({
                    "slot": "green",
                    "upstreams": [{ "address": "127.0.0.1:9002", "weight": 1 }]
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(staged.status, 200, "{}", staged.json);
    let promoted = harness
        .send(
            "POST",
            "/api/v1/deployments/api/promote",
            &json!({ "slot": "green" }),
        )
        .await;
    assert_eq!(promoted.status, 200, "{}", promoted.json);

    let audit = harness.get("/api/v1/audit?limit=50").await;
    assert_eq!(audit.status, 200, "{}", audit.json);
    assert_eq!(audit.json["chain_valid"], true);
    let records = audit.json["records"].as_array().expect("records");
    assert!(records.len() >= 2, "{records:?}");
    let rendered = audit.json.to_string();
    assert!(rendered.contains("admin.deployments.stage"), "{rendered}");
    assert!(rendered.contains("admin.deployments.promote"), "{rendered}");
    assert!(
        rendered.contains("4bf92f3577b34da6a3ce929d0e0e4736"),
        "{rendered}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn dashboard_assets_honor_enabled_flag_and_csp() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let enabled = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    for path in ["/ui/", "/ui/styles.css", "/ui/app.js"] {
        let response = enabled.raw(path, None).await;
        assert_eq!(response.status, 200, "{path}");
        let csp = response.csp;
        assert!(csp.contains("default-src 'self'"), "{path} {csp}");
        assert!(csp.contains("script-src 'self'"), "{path} {csp}");
        assert!(csp.contains("style-src 'self'"), "{path} {csp}");
        assert!(response.extra_headers.contains("nosniff"));
        assert!(response.extra_headers.contains("DENY"));
    }
    enabled.shutdown().await;

    let disabled = Harness::start(
        false,
        AdminConfig::default(),
        DashboardConfig {
            enabled: false,
            ..DashboardConfig::default()
        },
    )
    .await;
    let missing = disabled.raw("/ui/", None).await;
    assert_eq!(missing.status, 404);
    disabled.shutdown().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "shared live fixture exercises the conditional CRUD lifecycle"
)]
async fn per_resource_crud_etags_conflicts_and_full_config_validation() {
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let mut initial = harness.get("/api/v1/config").await.json;
    initial["listeners"]["wu11"] = json!({"bind": "127.0.0.1:6543", "protocol": "tcp"});
    assert_eq!(
        harness
            .client
            .put(format!("{}/api/v1/config", harness.base))
            .json(&initial)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let fixtures = [
        (
            "services",
            json!({"upstreams": [{"address": "127.0.0.1:9000"}]}),
        ),
        (
            "routes",
            json!({"service": "wu11", "hosts": ["example.com"]}),
        ),
        (
            "tcp-services",
            json!({"listener": "wu11", "upstreams": [{"address": "127.0.0.1:5432"}]}),
        ),
    ];
    for (kind, body) in &fixtures {
        let url = format!("{}/api/v1/{kind}/wu11", harness.base);
        let res = harness.client.put(&url).json(body).send().await.unwrap();
        assert_eq!(res.status(), 200, "{kind}");
        let tag = res.headers()["etag"].to_str().unwrap().to_owned();
        let value: Value = res.json().await.unwrap();
        assert!(value["revision_id"].is_string());
        let res = harness.client.get(&url).send().await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.headers()["etag"], tag);
        assert_eq!(res.json::<Value>().await.unwrap(), value["resource"]);
        assert_eq!(
            harness
                .client
                .get(&url)
                .header("if-none-match", &tag)
                .send()
                .await
                .unwrap()
                .status(),
            304
        );
        assert_eq!(
            harness
                .client
                .put(&url)
                .header("if-match", "\"stale\"")
                .json(body)
                .send()
                .await
                .unwrap()
                .status(),
            412
        );
        assert_eq!(
            harness
                .client
                .delete(&url)
                .header("if-match", "\"stale\"")
                .send()
                .await
                .unwrap()
                .status(),
            412
        );
        let res = harness
            .client
            .put(&url)
            .header("if-match", &tag)
            .json(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }
    let service = format!("{}/api/v1/services/wu11", harness.base);
    assert_eq!(
        harness
            .client
            .delete(service)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    let route = format!("{}/api/v1/routes/wu11", harness.base);
    let res = harness
        .client
        .put(&route)
        .json(&json!({"service": "missing"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
    for kind in ["routes", "services", "tcp-services"] {
        let url = format!("{}/api/v1/{kind}/wu11", harness.base);
        let tag = harness.client.get(&url).send().await.unwrap().headers()["etag"].clone();
        assert_eq!(
            harness
                .client
                .delete(&url)
                .header("if-match", tag)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(harness.client.get(&url).send().await.unwrap().status(), 404);
        assert_eq!(
            harness.client.delete(&url).send().await.unwrap().status(),
            404
        );
    }
    let url = format!("{}/api/v1/config", harness.base);
    let res = harness.client.get(&url).send().await.unwrap();
    let tag = res.headers()["etag"].clone();
    let config: Value = res.json().await.unwrap();
    assert_eq!(
        harness
            .client
            .get(&url)
            .header("if-none-match", tag.clone())
            .send()
            .await
            .unwrap()
            .status(),
        304
    );
    assert_eq!(
        harness
            .client
            .put(&url)
            .header("if-match", "\"stale\"")
            .json(&config)
            .send()
            .await
            .unwrap()
            .status(),
        412
    );
    assert_eq!(
        harness
            .client
            .put(&url)
            .header("if-match", tag)
            .json(&config)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn certificate_import_validates_matching_key_lists_and_deletes() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start_inner(
        false,
        AdminConfig::default(),
        DashboardConfig::default(),
        true,
    )
    .await;
    let cert = vaelway_tls::DevCa::generate_self_signed(&["import.example.com".into()], 1).unwrap();
    let other = vaelway_tls::DevCa::generate_self_signed(&["other.example.com".into()], 1).unwrap();
    let url = format!("{}/api/v1/certs/import", harness.base);
    let res = harness.client.post(&url).json(&json!({
        "id": "wu11", "cert_chain_pem": cert.cert_chain_pem, "private_key_pem": other.private_key_pem.as_str()
    })).send().await.unwrap();
    assert_eq!(res.status(), 400);
    let res = harness.client.post(&url).json(&json!({
        "id": "wu11", "cert_chain_pem": cert.cert_chain_pem, "private_key_pem": cert.private_key_pem.as_str()
    })).send().await.unwrap();
    assert_eq!(res.status(), 201);
    let value: Value = res.json().await.unwrap();
    assert_eq!(value["id"], "wu11");
    assert_eq!(value["source"], "imported");
    assert!(value.get("private_key_pem").is_none());
    let certs = harness.get("/api/v1/certs").await;
    assert!(
        certs
            .json
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["id"] == "wu11")
    );
    let url = format!("{}/api/v1/certs/wu11", harness.base);
    assert_eq!(
        harness.client.delete(&url).send().await.unwrap().status(),
        200
    );
    assert_eq!(
        harness.client.delete(&url).send().await.unwrap().status(),
        404
    );
    assert_eq!(
        harness
            .get("/api/v1/certs")
            .await
            .json
            .as_array()
            .unwrap()
            .len(),
        0
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn concurrent_if_match_writers_do_not_lose_updates() {
    let harness = Harness::start(false, AdminConfig::default(), DashboardConfig::default()).await;
    let url = format!("{}/api/v1/routes/concurrent", harness.base);
    let res = harness
        .client
        .put(&url)
        .json(&json!({"respond": {"body": "initial"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let tag = res.headers()["etag"].clone();
    let first = harness
        .client
        .put(&url)
        .header("if-match", tag.clone())
        .json(&json!({"respond": {"body": "first"}}));
    let second = harness
        .client
        .put(&url)
        .header("if-match", tag)
        .json(&json!({"respond": {"body": "second"}}));
    let (first, second) = tokio::join!(first.send(), second.send());
    let mut statuses = [
        first.unwrap().status().as_u16(),
        second.unwrap().status().as_u16(),
    ];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 412]);
    harness.shutdown().await;
}

fn password_admin() -> AdminConfig {
    use vaelway_core::config::AdminUserConfig;
    AdminConfig {
        enabled: true,
        users: vec![AdminUserConfig {
            username: "admin".into(),
            password_hash: vaelway_admin::password::hash_password("correct-password")
                .unwrap()
                .into(),
            roles: vec!["admin".into()],
        }],
        session_secret: Some("persistent-session-signing-secret".into()),
        ..AdminConfig::default()
    }
}

fn proxy_admin() -> AdminConfig {
    use vaelway_core::config::TrustedProxyAuthConfig;
    AdminConfig {
        enabled: true,
        trusted_proxy: Some(TrustedProxyAuthConfig {
            enabled: true,
            trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            groups_header: Some("X-Forwarded-Groups".into()),
            required_groups: vec!["admins".into()],
            shared_secret_header: Some("X-Proxy-Secret".into()),
            shared_secret: Some("proxy-secret".into()),
            ..TrustedProxyAuthConfig::default()
        }),
        ..AdminConfig::default()
    }
}

#[tokio::test]
async fn persistent_sessions_reject_removed_or_changed_credentials() {
    let admin = password_admin();
    let harness = Harness::start(false, admin.clone(), DashboardConfig::default()).await;
    let login = harness
        .client
        .post(format!("{}/api/v1/auth/login", harness.base))
        .json(&json!({"username": "admin", "password": "correct-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    harness.shutdown().await;
    let unchanged = Harness::start(false, admin.clone(), DashboardConfig::default()).await;
    assert_eq!(
        unchanged
            .request(
                "GET",
                "/api/v1/status",
                None,
                Some(("cookie", &cookie)),
                None
            )
            .await
            .status,
        200
    );
    unchanged.shutdown().await;
    for removed in [true, false] {
        let mut changed = admin.clone();
        if removed {
            changed.users.clear();
        } else {
            changed.users[0].password_hash = vaelway_admin::password::hash_password("new-password")
                .unwrap()
                .into();
        }
        let server = Harness::start(false, changed, DashboardConfig::default()).await;
        assert_eq!(
            server
                .request(
                    "GET",
                    "/api/v1/status",
                    None,
                    Some(("cookie", &cookie)),
                    None
                )
                .await
                .status,
            401
        );
        server.shutdown().await;
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end session lifecycle with negative CSRF and credential cases"
)]
async fn password_login_session_cookie_csrf_and_logout() {
    let harness = Harness::start(false, password_admin(), DashboardConfig::default()).await;
    let me = harness.get("/api/v1/auth/me").await;
    assert_eq!(me.json["authenticated"], false);
    assert_eq!(me.json["methods"]["password"], true);
    assert_eq!(harness.get("/metrics").await.status, 401);
    for (username, password) in [("admin", "wrong"), ("unknown", "correct-password")] {
        let result = harness
            .send(
                "POST",
                "/api/v1/auth/login",
                &json!({"username": username, "password": password}),
            )
            .await;
        assert_eq!(result.status, 401);
        assert_eq!(result.json["error"]["code"], "unauthorized");
        assert!(
            result.json["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty())
        );
    }
    let login = harness
        .client
        .post(format!("{}/api/v1/auth/login", harness.base))
        .header("x-forwarded-proto", "https")
        .json(&json!({"username": "ADMIN", "password": "correct-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status().as_u16(), 200);
    let set_cookie = login.headers()["set-cookie"].to_str().unwrap();
    assert!(set_cookie.starts_with("vaelway_session="));
    for attribute in [
        "; HttpOnly",
        "; SameSite=Strict",
        "; Path=/",
        "; Max-Age=28800",
        "; Secure",
    ] {
        assert!(set_cookie.contains(attribute), "{set_cookie}");
    }
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let body: Value = login.json().await.unwrap();
    assert_eq!(body["actor"]["id"], "user:admin");
    assert!(body["expires_at"].as_str().unwrap().ends_with('Z'));
    let status = harness
        .request(
            "GET",
            "/api/v1/status",
            None,
            Some(("cookie", &cookie)),
            None,
        )
        .await;
    assert_eq!(status.status, 200);
    let me = harness
        .request(
            "GET",
            "/api/v1/auth/me",
            None,
            Some(("cookie", &cookie)),
            None,
        )
        .await;
    assert_eq!(me.json["authenticated"], true);
    assert_eq!(me.json["actor"]["auth_kind"], "session");
    assert_eq!(
        harness
            .request(
                "POST",
                "/api/v1/config/reload",
                None,
                Some(("cookie", &cookie)),
                Some("{}".into())
            )
            .await
            .status,
        403
    );
    for site in [
        Some("cross-site"),
        Some("same-site"),
        Some("same-origin"),
        Some("none"),
        None,
    ] {
        let mut request = harness
            .client
            .post(format!("{}/api/v1/config/reload", harness.base))
            .header("cookie", &cookie)
            .header("x-vaelway-requested-with", "dashboard")
            .json(&json!({}));
        if let Some(site) = site {
            request = request.header("sec-fetch-site", site);
        }
        let result = request.send().await.unwrap();
        assert_eq!(
            result.status().as_u16(),
            if matches!(site, Some("cross-site" | "same-site")) {
                403
            } else {
                200
            }
        );
    }
    // Credentials take priority over cookies, even if the supplied token is wrong.
    let priority = harness
        .request(
            "GET",
            "/api/v1/status",
            Some("wrong"),
            Some(("cookie", &cookie)),
            None,
        )
        .await;
    assert_eq!(priority.status, 401);
    let mut tampered = cookie.clone();
    tampered.push('a');
    assert_eq!(
        harness
            .request(
                "GET",
                "/api/v1/status",
                None,
                Some(("cookie", &tampered)),
                None
            )
            .await
            .status,
        401
    );
    let no_csrf = harness
        .request(
            "POST",
            "/api/v1/auth/logout",
            None,
            Some(("cookie", &cookie)),
            None,
        )
        .await;
    assert_eq!(no_csrf.status, 403);
    let logout = harness
        .client
        .post(format!("{}/api/v1/auth/logout", harness.base))
        .header("cookie", &cookie)
        .header("x-vaelway-requested-with", "dashboard")
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status().as_u16(), 200);
    assert!(
        logout.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        harness
            .request(
                "GET",
                "/api/v1/status",
                None,
                Some(("cookie", &cookie)),
                None
            )
            .await
            .status,
        401
    );
    let audit = harness
        .state
        .audit
        .query_with(&vaelx_audit_core::AuditQuery::new())
        .await
        .unwrap();
    let records = serde_json::to_string(&audit.records).unwrap();
    assert!(records.contains("auth.login"));
    assert!(records.contains("auth.logout"));
    assert!(!records.contains("correct-password"));
    harness.shutdown().await;
}

#[tokio::test]
async fn login_rate_limit_blocks_excessive_attempts() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(false, password_admin(), DashboardConfig::default()).await;
    for _ in 0..10 {
        assert_eq!(
            harness
                .send(
                    "POST",
                    "/api/v1/auth/login",
                    &json!({"username": "unknown", "password": "wrong"})
                )
                .await
                .status,
            401
        );
    }
    let response = harness
        .client
        .post(format!("{}/api/v1/auth/login", harness.base))
        .json(&json!({"username": "admin", "password": "correct-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 429);
    assert_eq!(response.headers()["retry-after"], "60");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "rate_limited");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty())
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn trusted_proxy_auth_enforces_cidr_shared_secret_and_groups() {
    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt as _;
    let harness = Harness::start(false, proxy_admin(), DashboardConfig::default()).await;
    assert_eq!(harness.get("/api/v1/status").await.status, 401);
    assert_eq!(harness.get("/metrics").await.status, 401);
    for (peer, secret, groups, expected) in [
        (
            Some("127.0.0.1:1234"),
            Some("proxy-secret"),
            Some("users, admins"),
            200,
        ),
        (
            Some("198.51.100.10:1234"),
            Some("proxy-secret"),
            Some("admins"),
            401,
        ),
        (None, Some("proxy-secret"), Some("admins"), 401),
        (Some("127.0.0.1:1234"), None, Some("admins"), 401),
        (Some("127.0.0.1:1234"), Some("wrong"), Some("admins"), 401),
        (Some("127.0.0.1:1234"), Some("proxy-secret"), None, 403),
        (
            Some("127.0.0.1:1234"),
            Some("proxy-secret"),
            Some("notadmins"),
            403,
        ),
    ] {
        let mut request = Request::builder()
            .uri("/api/v1/auth/me")
            .header("X-Forwarded-User", "alice");
        if let Some(secret) = secret {
            request = request.header("X-Proxy-Secret", secret);
        }
        if let Some(groups) = groups {
            request = request.header("X-Forwarded-Groups", groups);
        }
        let mut request = request.body(Body::empty()).unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
        }
        let mut protected = Request::builder()
            .uri("/api/v1/status")
            .body(Body::empty())
            .unwrap();
        *protected.headers_mut() = request.headers().clone();
        *protected.extensions_mut() = request.extensions().clone();
        let router = vaelway_admin::build_router(harness.state.clone());
        assert_eq!(
            router
                .clone()
                .oneshot(protected)
                .await
                .unwrap()
                .status()
                .as_u16(),
            expected
        );
        let me = router.oneshot(request).await.unwrap();
        let bytes = axum::body::to_bytes(me.into_body(), 8192).await.unwrap();
        let me: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(me["authenticated"], expected == 200);
        if expected == 200 {
            assert_eq!(me["actor"]["id"], "proxy:alice");
            assert_eq!(me["actor"]["auth_kind"], "trusted_proxy");
        }
    }
    assert_eq!(
        harness
            .send(
                "POST",
                "/api/v1/auth/login",
                &json!({"username": "admin", "password": "anything"})
            )
            .await
            .status,
        404
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn trusted_proxy_mutations_require_csrf_headers() {
    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt as _;
    let harness = Harness::start(false, proxy_admin(), DashboardConfig::default()).await;
    for (header, site, expected) in [
        (None, None, 403),
        (Some("dashboard"), None, 200),
        (Some("dashboard"), Some("cross-site"), 403),
        (Some("dashboard"), Some("same-origin"), 200),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri("/api/v1/config/reload")
            .header("X-Forwarded-User", "alice")
            .header("X-Forwarded-Groups", "admins")
            .header("X-Proxy-Secret", "proxy-secret")
            .header("content-type", "application/json");
        if let Some(value) = header {
            request = request.header("X-Vaelway-Requested-With", value);
        }
        if let Some(value) = site {
            request = request.header("Sec-Fetch-Site", value);
        }
        let mut request = request.body(Body::from("{}")).unwrap();
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let response = vaelway_admin::build_router(harness.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn redacted_config_put_preserves_user_password_hashes_session_and_proxy_secrets() {
    let mut admin = password_admin();
    admin.trusted_proxy = proxy_admin().trusted_proxy;
    let harness = Harness::start(false, admin.clone(), DashboardConfig::default()).await;
    harness.runtime.config.lock().unwrap().admin = admin.clone();
    let login = harness
        .client
        .post(format!("{}/api/v1/auth/login", harness.base))
        .json(&json!({"username": "admin", "password": "correct-password"}))
        .send()
        .await
        .unwrap();
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let config = harness
        .request(
            "GET",
            "/api/v1/config",
            None,
            Some(("cookie", &cookie)),
            None,
        )
        .await;
    assert_eq!(config.status, 200);
    for path in [
        "/admin/users/0/password_hash",
        "/admin/session_secret",
        "/admin/trusted_proxy/shared_secret",
    ] {
        assert_eq!(config.json.pointer(path).unwrap(), "[REDACTED]");
    }
    let response = harness
        .client
        .put(format!("{}/api/v1/config", harness.base))
        .header("cookie", cookie)
        .header("x-vaelway-requested-with", "dashboard")
        .json(&config.json)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        200,
        "{}",
        response.text().await.unwrap()
    );
    {
        let live = harness.runtime.config.lock().unwrap();
        assert_eq!(
            live.admin.users[0].password_hash.expose(),
            admin.users[0].password_hash.expose()
        );
        assert_eq!(live.admin.session_secret, admin.session_secret);
        assert_eq!(live.admin.trusted_proxy, admin.trusted_proxy);
    }
    harness.shutdown().await;
}

struct Harness {
    state: Arc<AdminState>,
    base: String,
    client: reqwest::Client,
    ready: Arc<AtomicBool>,
    healthy: Arc<AtomicBool>,
    initial_revision: Arc<Mutex<String>>,
    shutdown_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<Result<(), VaelwayError>>,
    runtime: Arc<FakeRuntime>,
    listening: Arc<AtomicBool>,
}

struct HttpResult {
    status: u16,
    json: Value,
    content_type: String,
    csp: String,
    extra_headers: String,
}

impl Harness {
    async fn start(seed_revision: bool, admin: AdminConfig, dashboard: DashboardConfig) -> Self {
        Self::start_inner(seed_revision, admin, dashboard, false).await
    }

    async fn start_inner(
        seed_revision: bool,
        admin: AdminConfig,
        dashboard: DashboardConfig,
        real_certs: bool,
    ) -> Self {
        let ready = Arc::new(AtomicBool::new(false));
        let listening = Arc::new(AtomicBool::new(true));
        let healthy = Arc::new(AtomicBool::new(false));
        let deployments = Arc::new(DeploymentManager::in_memory());
        let mut config = sample_config();
        config
            .admin
            .bearer_tokens
            .push(SecretString::new("super-secret-token"));
        let initial = if seed_revision {
            deployments
                .record_config_revision(RevisionKind::Initial, "test", "initial", &config)
                .expect("initial revision")
                .revision_id
        } else {
            String::new()
        };
        let runtime = Arc::new(FakeRuntime {
            config: Mutex::new(config),
            deployments: Arc::clone(&deployments),
        });
        let book = Arc::new(Mutex::new(Vec::new()));
        let mut admin = admin;
        admin.bind.set_port(0);
        let (cert_store, acme): (Arc<dyn CertificateStore>, Arc<dyn AcmeAdminController>) =
            if real_certs {
                let store = Arc::new(vaelway_tls::MemoryCertificateStore::new());
                let resolver = Arc::new(vaelway_tls::DynamicCertResolver::new_ring());
                let manager = vaelway_tls::AcmeManager::new(
                    vaelway_core::config::AcmeConfig::default(),
                    None,
                    store.clone(),
                    resolver,
                    None,
                );
                (store, Arc::new(manager))
            } else {
                (
                    Arc::new(FakeCerts {
                        book: Arc::clone(&book),
                    }),
                    Arc::new(FakeAcme { book }),
                )
            };
        let state = AdminState::try_new(
            admin,
            dashboard,
            AdminDependencies {
                runtime: runtime.clone(),
                proxy_status: Arc::new(FakeProxy {
                    started_at: OffsetDateTime::now_utc(),
                    listening: listening.clone(),
                }),
                deployments,
                health_checker: Arc::new(FakeHealth {
                    healthy: Arc::clone(&healthy),
                }),
                cert_store,
                acme,
                metrics: PrometheusRecorder::new().handle(),
                audit: Arc::new(VaelwayAuditLog::new(None, "vaelway-admin").expect("audit")),
                ready: Arc::clone(&ready),
                started_at: OffsetDateTime::now_utc(),
            },
        )
        .expect("admin state");
        let (tx, rx) = watch::channel(false);
        let state = Arc::new(state);
        let (addr, handle) = AdminServer::start(state.clone(), rx).await.expect("start");
        Self {
            state,
            runtime,
            listening,
            base: format!("http://{addr}"),
            client: reqwest::Client::builder().build().expect("client"),
            ready,
            healthy,
            initial_revision: Arc::new(Mutex::new(initial)),
            shutdown_tx: tx,
            handle,
        }
    }

    async fn get(&self, path: &str) -> HttpResult {
        self.request("GET", path, None, None, None).await
    }

    async fn authed(&self, path: &str, token: &str) -> HttpResult {
        self.request("GET", path, Some(token), None, None).await
    }

    async fn send(&self, method: &str, path: &str, body: &Value) -> HttpResult {
        self.request(method, path, None, None, Some(body.to_string()))
            .await
    }

    async fn raw(&self, path: &str, token: Option<&str>) -> HttpResult {
        self.request("GET", path, token, None, None).await
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        extra: Option<(&str, &str)>,
        body: Option<String>,
    ) -> HttpResult {
        let url = format!("{}{path}", self.base);
        let mut builder = self.client.request(method.parse().expect("method"), url);
        if let Some(token) = bearer {
            builder = builder.bearer_auth(token);
        }
        if let Some((name, value)) = extra {
            builder = builder.header(name, value);
        }
        if let Some(body) = body {
            builder = builder
                .header("content-type", "application/json")
                .body(body);
        }
        let response = builder.send().await.expect("request");
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let csp = response
            .headers()
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let nosniff = response
            .headers()
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let frame = response
            .headers()
            .get("x-frame-options")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let text = response.text().await.expect("body");
        let json = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        HttpResult {
            status,
            json,
            content_type,
            csp,
            extra_headers: format!("{nosniff} {frame}"),
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.handle.await;
    }
}

fn sample_config() -> VaelwayConfig {
    let mut config = VaelwayConfig::default();
    config.listeners.insert(
        "http".to_owned(),
        ListenerConfig {
            bind: "127.0.0.1:8080".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        },
    );
    config.listeners.insert(
        "pg".to_owned(),
        ListenerConfig {
            bind: "127.0.0.1:5432".parse().expect("pg bind"),
            protocol: ListenerProtocol::Tcp,
            ..ListenerConfig::default()
        },
    );
    let mut slots = BTreeMap::new();
    slots.insert(
        "blue".to_owned(),
        SlotConfig {
            weight: 100,
            upstreams: vec![UpstreamConfig {
                address: "127.0.0.1:9001".to_owned(),
                weight: 1,
                max_conns: None,
            }],
        },
    );
    config.services.insert(
        "api".to_owned(),
        ServiceConfig {
            slots,
            ..ServiceConfig::default()
        },
    );
    config.tcp_services.insert(
        "postgres".to_owned(),
        TcpServiceConfig {
            listener: "pg".to_owned(),
            mode: TcpTlsMode::Postgres,
            upstreams: vec![UpstreamConfig {
                address: "127.0.0.1:5432".to_owned(),
                weight: 1,
                max_conns: None,
            }],
            ..TcpServiceConfig::default()
        },
    );
    config
}

fn jwks_json(signing_key: &SigningKey) -> String {
    let x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"test-key","x":"{x}"}}]}}"#
    )
}

fn sign_jwt(signing_key: &SigningKey, sub: &str, iss: &str, aud: &str, scope: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"test-key"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": iss,
            "sub": sub,
            "aud": aud,
            "exp": 2_000_000_000_i64,
            "iat": 1_700_000_000_i64,
            "scope": scope
        })
        .to_string(),
    );
    let signing_input = format!("{header}.{payload}");
    let signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

struct FakeRuntime {
    config: Mutex<VaelwayConfig>,
    deployments: Arc<DeploymentManager>,
}

struct FakeProxy {
    started_at: OffsetDateTime,
    listening: Arc<AtomicBool>,
}

struct FakeHealth {
    healthy: Arc<AtomicBool>,
}

struct FakeCerts {
    book: Arc<Mutex<Vec<CertMetadata>>>,
}

struct FakeAcme {
    book: Arc<Mutex<Vec<CertMetadata>>>,
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl RuntimeControl for FakeRuntime {
    fn current_config<'life0, 'async_trait>(&'life0 self) -> BoxFut<'async_trait, VaelwayConfig>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    fn apply_config_patch<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        actor: &'life1 str,
        reason: &'life2 str,
        new_config: VaelwayConfig,
    ) -> BoxFut<'async_trait, Result<String, VaelwayError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let revision = self.deployments.record_config_revision(
                RevisionKind::ConfigApply,
                actor,
                reason,
                &new_config,
            )?;
            *self.config.lock().unwrap_or_else(PoisonError::into_inner) = new_config;
            Ok(revision.revision_id)
        })
    }

    fn rollback_config_revision<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        actor: &'life1 str,
        revision_id: &'life2 str,
        reason: &'life3 str,
    ) -> BoxFut<'async_trait, Result<String, VaelwayError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let config = self.deployments.get_config_for_rollback(revision_id)?;
            let revision = self.deployments.record_config_revision(
                RevisionKind::ConfigRollback,
                actor,
                reason,
                &config,
            )?;
            *self.config.lock().unwrap_or_else(PoisonError::into_inner) = config;
            Ok(revision.revision_id)
        })
    }

    fn trigger_reload<'life0, 'life1, 'async_trait>(
        &'life0 self,
        actor: &'life1 str,
    ) -> BoxFut<'async_trait, Result<String, VaelwayError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let config = self
                .config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let revision = self.deployments.record_config_revision(
                RevisionKind::ConfigReload,
                actor,
                "reload",
                &config,
            )?;
            Ok(revision.revision_id)
        })
    }

    fn provider_health<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Vec<ProviderHealth>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            vec![ProviderHealth {
                name: "file".to_owned(),
                healthy: true,
                degraded: false,
                message: None,
                last_sync: Some(OffsetDateTime::now_utc()),
            }]
        })
    }
}

impl ProxyStatusProvider for FakeProxy {
    fn snapshot_status<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, ProxyRuntimeStatus>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            ProxyRuntimeStatus {
                revision_id: "rev-test".to_owned(),
                generation: 1,
                started_at: self.started_at,
                uptime_secs: 42,
                listeners: vec![ListenerStatus {
                    name: "http".to_owned(),
                    bind: "127.0.0.1:8080".parse().expect("listener"),
                    protocol: ListenerProtocol::Http,
                    tls: false,
                    active_connections: 2,
                    listening: self.listening.load(Ordering::Acquire),
                }],
                total_routes: 0,
                total_services: 1,
                total_tcp_services: 1,
            }
        })
    }

    fn upstream_health<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Vec<ServiceHealthReport>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            vec![ServiceHealthReport {
                name: "api".to_owned(),
                protocol: vaelway_admin::external::vaelway_core::config::UpstreamProtocol::Http1,
                lb: vaelway_admin::external::vaelway_core::config::LbAlgorithm::RoundRobin,
                slots: vec![SlotStatusReport {
                    name: "blue".to_owned(),
                    weight: 100,
                    generation: 1,
                    upstreams: vec![UpstreamHealthReport {
                        address: "127.0.0.1:9001".to_owned(),
                        healthy: true,
                        active_connections: 0,
                        consecutive_failures: 0,
                        circuit_state: "closed".to_owned(),
                        last_error: None,
                        last_checked: None,
                    }],
                }],
            }]
        })
    }
}

impl SlotHealthChecker for FakeHealth {
    fn check_slot_health<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        service: &'life1 str,
        slot: &'life2 str,
    ) -> BoxFut<'async_trait, SlotHealthSummary>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let healthy = self.healthy.load(Ordering::Relaxed);
            SlotHealthSummary {
                service: service.to_owned(),
                slot: slot.to_owned(),
                total_upstreams: 1,
                healthy_upstreams: usize::from(healthy),
                open_circuit_breakers: 0,
                healthy,
            }
        })
    }
}

impl CertificateStore for FakeCerts {
    fn get<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _domain_or_id: &'life1 str,
    ) -> BoxFut<
        'async_trait,
        Result<
            Option<vaelway_admin::external::vaelway_core::traits::StoredCertificate>,
            VaelwayError,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(None) })
    }

    fn put<'life0, 'async_trait>(
        &'life0 self,
        cert: vaelway_admin::external::vaelway_core::traits::StoredCertificate,
    ) -> BoxFut<'async_trait, Result<CertMetadata, VaelwayError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let meta = cert.metadata.clone();
            self.book
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(meta.clone());
            Ok(meta)
        })
    }

    fn delete<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _domain_or_id: &'life1 str,
    ) -> BoxFut<'async_trait, Result<bool, VaelwayError>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(false) })
    }

    fn list<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFut<'async_trait, Result<Vec<CertMetadata>, VaelwayError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(self
                .book
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone())
        })
    }

    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<CertStoreEvent> {
        let (_tx, rx) = tokio::sync::broadcast::channel(1);
        rx
    }
}

impl AcmeAdminController for FakeAcme {
    fn issue_domains<'life0, 'async_trait>(
        &'life0 self,
        domains: Vec<String>,
    ) -> BoxFut<'async_trait, Result<Vec<CertMetadata>, VaelwayError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(vec![self.insert(
                "issued",
                domains,
                CertSource::AcmeHttp01,
                40,
            )])
        })
    }

    fn renew_all_due<'life0, 'async_trait>(
        &'life0 self,
        _force: bool,
    ) -> BoxFut<'async_trait, Result<Vec<CertMetadata>, VaelwayError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(vec![self.insert(
                "renewed",
                vec!["renewed.example.com".to_owned()],
                CertSource::AcmeHttp01,
                60,
            )])
        })
    }

    fn generate_self_signed<'life0, 'async_trait>(
        &'life0 self,
        domains: Vec<String>,
        days: u32,
    ) -> BoxFut<'async_trait, Result<CertMetadata, VaelwayError>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(self.insert("self", domains, CertSource::SelfSigned, days)) })
    }
}

impl FakeAcme {
    fn insert(
        &self,
        id: &str,
        domains: Vec<String>,
        source: CertSource,
        days: u32,
    ) -> CertMetadata {
        let now = OffsetDateTime::now_utc();
        let meta = CertMetadata {
            id: format!("{id}-{}", domains.first().map_or("cert", String::as_str)),
            domains,
            issuer: "Vaelway Test CA".to_owned(),
            not_before: now,
            not_after: now + vaelway_admin::external::time::Duration::days(i64::from(days.max(1))),
            serial_hex: "0a".to_owned(),
            source,
            encrypted_at_rest: false,
        };
        self.book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(meta.clone());
        meta
    }
}

async fn send_proxy_req(
    router: &axum::Router,
    method: &str,
    uri: &str,
    peer: &str,
    csrf: bool,
    body: &str,
) -> u16 {
    use std::net::SocketAddr;

    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt as _;

    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-Forwarded-User", "alice")
        .header("X-Forwarded-Groups", "admins")
        .header("X-Proxy-Secret", "proxy-secret")
        .header("content-type", "application/json");
    if csrf {
        req = req.header("X-Vaelway-Requested-With", "dashboard");
    }
    let mut req = req.body(Body::from(body.to_owned())).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    router.clone().oneshot(req).await.unwrap().status().as_u16()
}

#[tokio::test]
async fn admin_ip_filter_and_trusted_proxy_lists_and_ip_list_endpoints() {
    use vaelway_admin::external::vaelway_core::config::IpFilterConfig;
    use vaelway_admin::external::vaelway_core::ip_lists::IpListSourceKind;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut admin = proxy_admin();
    let proxy = admin.trusted_proxy.as_mut().unwrap();
    proxy.trusted_cidrs.clear();
    proxy.trusted_lists = vec!["proxies".to_owned()];
    admin.ip_filter = Some(IpFilterConfig {
        allow_lists: vec!["admins".to_owned()],
        deny_lists: vec!["bans".to_owned()],
        ..IpFilterConfig::default()
    });

    let harness = Harness::start(false, admin, DashboardConfig::default()).await;
    for (name, cidr) in [("proxies", "10.10.0.0/16"), ("admins", "10.10.0.0/16")] {
        harness
            .state
            .ip_lists
            .upsert_list(name, IpListSourceKind::Inline, 10, false);
        harness
            .state
            .ip_lists
            .update_compiled(name, &[cidr.parse().unwrap()], None, 1)
            .unwrap();
    }
    harness
        .state
        .ip_lists
        .upsert_list("bans", IpListSourceKind::Api, 10, false);

    let router = vaelway_admin::build_router(harness.state.clone());
    assert_eq!(
        send_proxy_req(
            &router,
            "GET",
            "/api/v1/ip-lists",
            "10.10.1.5:5000",
            false,
            ""
        )
        .await,
        200
    );
    assert_eq!(
        send_proxy_req(
            &router,
            "GET",
            "/api/v1/ip-lists",
            "198.51.100.20:5000",
            false,
            ""
        )
        .await,
        403
    );
    assert_eq!(
        send_proxy_req(
            &router,
            "POST",
            "/api/v1/ip-lists/bans/entries",
            "10.10.1.5:5000",
            false,
            r#"{"cidr":"192.0.2.99/32"}"#,
        )
        .await,
        403
    );
    assert_eq!(
        send_proxy_req(
            &router,
            "POST",
            "/api/v1/ip-lists/bans/entries",
            "10.10.1.5:5000",
            true,
            r#"{"cidr":"192.0.2.99/32"}"#,
        )
        .await,
        201
    );
    assert_eq!(
        send_proxy_req(
            &router,
            "POST",
            "/api/v1/ip-lists/admins/refresh",
            "10.10.1.5:5000",
            true,
            "",
        )
        .await,
        409
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn ip_list_unban_accepts_query_raw_and_encoded_cidr_paths() {
    use vaelway_admin::external::vaelway_core::ip_lists::IpListSourceKind;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut admin = proxy_admin();
    admin.trusted_proxy.as_mut().unwrap().trusted_cidrs = vec!["10.10.0.0/16".parse().unwrap()];
    let harness = Harness::start(false, admin, DashboardConfig::default()).await;
    harness
        .state
        .ip_lists
        .upsert_list("bans", IpListSourceKind::Api, 10, false);
    let router = vaelway_admin::build_router(harness.state.clone());
    for (cidr, suffix) in [
        ("192.0.2.0/24", "/192.0.2.0/24"),
        ("192.0.2.0/24", "/192.0.2.0%2F24"),
        ("2001:db8::/32", "/2001%3Adb8%3A%3A%2F32"),
        ("2001:db8::/32", "/2001%3adb8%3a%3a%2f32"),
        ("2001:db8::/32", "?cidr=2001%3Adb8%3A%3A%2F32"),
    ] {
        let body = serde_json::json!({"cidr": cidr}).to_string();
        assert_eq!(
            send_proxy_req(
                &router,
                "POST",
                "/api/v1/ip-lists/bans/entries",
                "10.10.1.5:5000",
                true,
                &body,
            )
            .await,
            201,
        );
        let path = format!("/api/v1/ip-lists/bans/entries{suffix}");
        assert_eq!(
            send_proxy_req(&router, "DELETE", &path, "10.10.1.5:5000", true, "").await,
            200,
            "{path}",
        );
        assert_eq!(
            send_proxy_req(&router, "DELETE", &path, "10.10.1.5:5000", true, "").await,
            404,
            "{path}",
        );
    }
    assert_eq!(
        send_proxy_req(
            &router,
            "DELETE",
            "/api/v1/ip-lists/bans/entries/not-an-ip",
            "10.10.1.5:5000",
            true,
            "",
        )
        .await,
        400,
    );
    for suffix in [
        "192.0.2.0%2F24/../config",
        "192.0.2.0%252F24",
        "..%2Fconfig",
    ] {
        let path = format!("/api/v1/ip-lists/bans/entries/{suffix}");
        assert_eq!(
            send_proxy_req(&router, "DELETE", &path, "10.10.1.5:5000", true, "").await,
            400,
            "{path}",
        );
    }
    assert_eq!(
        send_proxy_req(
            &router,
            "GET",
            "/api/v1/ip-lists/bans/entries/192.0.2.0%2F24",
            "10.10.1.5:5000",
            true,
            "",
        )
        .await,
        400,
    );
    assert_eq!(
        send_proxy_req(
            &router,
            "DELETE",
            "/api/v1/ip-lists/bans/entries/192.0.2.0%2F24",
            "198.51.100.1:5000",
            true,
            "",
        )
        .await,
        401,
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn login_sets_secure_cookie_via_trusted_proxy_lists() {
    use std::net::SocketAddr;

    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt as _;
    use vaelway_admin::external::vaelway_core::config::TrustedProxyAuthConfig;
    use vaelway_admin::external::vaelway_core::ip_lists::IpListSourceKind;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut admin = password_admin();
    admin.trusted_proxy = Some(TrustedProxyAuthConfig {
        enabled: true,
        trusted_cidrs: Vec::new(),
        trusted_lists: vec!["proxies".to_owned()],
        ..TrustedProxyAuthConfig::default()
    });
    let harness = Harness::start(false, admin, DashboardConfig::default()).await;
    harness
        .state
        .ip_lists
        .upsert_list("proxies", IpListSourceKind::Inline, 10, false);
    harness
        .state
        .ip_lists
        .update_compiled("proxies", &["10.10.0.0/16".parse().unwrap()], None, 1)
        .unwrap();

    let router = vaelway_admin::build_router(harness.state.clone());
    let login_from = |peer: &str| {
        let router = router.clone();
        let peer: SocketAddr = peer.parse().unwrap();
        async move {
            let mut req = Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .header("x-forwarded-proto", "https")
                .body(Body::from(
                    r#"{"username":"admin","password":"correct-password"}"#,
                ))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), 200);
            resp.headers()["set-cookie"].to_str().unwrap().to_owned()
        }
    };

    let trusted_cookie = login_from("10.10.1.5:5000").await;
    assert!(trusted_cookie.starts_with("vaelway_session="));
    assert!(trusted_cookie.contains("; Secure"), "{trusted_cookie}");

    let untrusted_cookie = login_from("198.51.100.5:5000").await;
    assert!(untrusted_cookie.starts_with("vaelway_session="));
    assert!(!untrusted_cookie.contains("; Secure"), "{untrusted_cookie}");

    harness.shutdown().await;
}

#[tokio::test]
async fn oidc_login_tx_cookie_secure_only_for_trusted_https_peer() {
    use std::io::{Read as _, Write as _};
    use std::net::SocketAddr;

    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt as _;
    use vaelway_core::config::OidcConfig;

    let _ = rustls::crypto::ring::default_provider().install_default();
    // Minimal raw-TCP discovery mock (login only needs discovery).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let issuer = format!("http://{mock_addr}");
    let issuer_clone = issuer.clone();
    let server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = vec![0_u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let payload = json!({
                "issuer": issuer_clone,
                "authorization_endpoint": format!("{issuer_clone}/authorize"),
                "token_endpoint": format!("{issuer_clone}/token"),
                "jwks_uri": format!("{issuer_clone}/jwks.json"),
            })
            .to_string();
            let _ = text;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    let admin = AdminConfig {
        enabled: true,
        oidc: Some(OidcConfig {
            issuer: issuer.clone(),
            client_id: "test-client".to_owned(),
            redirect_url: "http://127.0.0.1:9090/api/v1/auth/oidc/callback".to_owned(),
            cookie_secret: SecretString::new("0123456789abcdef0123456789abcdef"),
            allow_insecure_http: true,
            allow_private_ips: true,
            ..OidcConfig::default()
        }),
        ..AdminConfig::default()
    };
    let harness = Harness::start(false, admin, DashboardConfig::default()).await;
    let router = vaelway_admin::build_router(harness.state.clone());
    let login_from = |peer: &str| {
        let router = router.clone();
        let peer: SocketAddr = peer.parse().unwrap();
        async move {
            let mut req = Request::builder()
                .method("GET")
                .uri("/api/v1/auth/oidc/login")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), 302, "oidc login should redirect");
            resp.headers()["set-cookie"].to_str().unwrap().to_owned()
        }
    };
    // Untrusted non-loopback peer cannot spoof Secure via X-Forwarded-Proto.
    let untrusted = login_from("198.51.100.5:5000").await;
    assert!(untrusted.starts_with("vaelway_oidc_tx="), "{untrusted}");
    assert!(!untrusted.contains("; Secure"), "{untrusted}");
    // Loopback peer is trusted (mirrors password login), so Secure is set.
    let trusted = login_from("127.0.0.1:5000").await;
    assert!(trusted.contains("; Secure"), "{trusted}");
    harness.shutdown().await;
    drop(server);
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "mock IdP plus full admin OIDC flow")]
#[expect(
    clippy::if_not_else,
    reason = "mock token error branch kept first for readability"
)]
async fn oidc_admin_login_flow_issues_session_and_audits() {
    use std::io::{Read as _, Write as _};
    use std::sync::Mutex as StdMutex;
    use vaelway_core::config::OidcConfig;
    use vaelway_tls::oidc::pkce_challenge_s256;

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }
    fn form_get(body: &str, key: &str) -> String {
        body.split('&')
            .find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                (k == key).then(|| v.to_string())
            })
            .unwrap_or_default()
    }
    fn query_get(target: &str, key: &str) -> String {
        let query = target.split('?').nth(1).unwrap_or_default();
        form_get(query, key)
    }

    let _ = rustls::crypto::ring::default_provider().install_default();
    // Raw-TCP mock OIDC IdP (admin test crate has no axum dev-dependency).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let issuer = format!("http://{mock_addr}");
    let signing_key = SigningKey::from_bytes(&[3_u8; 32]);
    let jwk = json!({"kty":"OKP","crv":"Ed25519","kid":"test-key","alg":"EdDSA","use":"sig","x": b64(&signing_key.verifying_key().to_bytes())});
    let challenge_slot: Arc<StdMutex<String>> = Arc::new(StdMutex::new(String::new()));
    let nonce_slot: Arc<StdMutex<String>> = Arc::new(StdMutex::new(String::new()));
    let key_clone = signing_key.clone();
    let issuer_clone = issuer.clone();
    let challenge_clone = challenge_slot.clone();
    let nonce_clone = nonce_slot.clone();
    let server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = vec![0_u8; 16384];
            let n = stream.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let mut parts = text.splitn(2, "\r\n\r\n");
            let head = parts.next().unwrap_or_default();
            let body = parts.next().unwrap_or_default();
            let request_line = head.lines().next().unwrap_or_default();
            let target = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let path = target.split('?').next().unwrap_or_default().to_owned();
            let (status, payload): (&str, String) = match path.as_str() {
                "/.well-known/openid-configuration" => (
                    "200 OK",
                    json!({
                        "issuer": issuer_clone,
                        "authorization_endpoint": format!("{issuer_clone}/authorize"),
                        "token_endpoint": format!("{issuer_clone}/token"),
                        "jwks_uri": format!("{issuer_clone}/jwks.json"),
                    })
                    .to_string(),
                ),
                "/jwks.json" => ("200 OK", json!({"keys":[jwk]}).to_string()),
                "/authorize" => {
                    *challenge_clone.lock().unwrap() = query_get(&target, "code_challenge");
                    *nonce_clone.lock().unwrap() = query_get(&target, "nonce");
                    (
                        "200 OK",
                        json!({"code":"test-code","state": query_get(&target, "state")})
                            .to_string(),
                    )
                }
                "/token" => {
                    let verifier = form_get(body, "code_verifier");
                    if pkce_challenge_s256(&verifier) != *challenge_clone.lock().unwrap() {
                        ("400 Bad Request", "{}".to_owned())
                    } else {
                        let now = OffsetDateTime::now_utc().unix_timestamp();
                        let header = b64(json!({"alg":"EdDSA","typ":"JWT","kid":"test-key"})
                            .to_string()
                            .as_bytes());
                        let payload = b64(json!({
                            "iss": issuer_clone, "aud":"test-client", "sub":"user-123",
                            "email":"user@example.com", "groups":["admins"],
                            "nonce": nonce_clone.lock().unwrap().clone(),
                            "exp": now + 3600, "iat": now,
                        })
                        .to_string()
                        .as_bytes());
                        let signing_input = format!("{header}.{payload}");
                        let sig = b64(&key_clone.sign(signing_input.as_bytes()).to_bytes());
                        ("200 OK", json!({"access_token":"unused","id_token": format!("{signing_input}.{sig}")}).to_string())
                    }
                }
                _ => ("404 Not Found", "{}".to_owned()),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    let admin = AdminConfig {
        enabled: true,
        session_secret: Some(SecretString::new("persistent-session-secret-for-test")),
        oidc: Some(OidcConfig {
            issuer: issuer.clone(),
            client_id: "test-client".to_owned(),
            client_secret: Some(SecretString::new("test-secret")),
            redirect_url: "http://127.0.0.1:9090/api/v1/auth/oidc/callback".to_owned(),
            cookie_secret: SecretString::new("0123456789abcdef0123456789abcdef"),
            allow_insecure_http: true,
            allow_private_ips: true,
            ..OidcConfig::default()
        }),
        ..AdminConfig::default()
    };
    let admin_template = admin.clone();
    let harness = Harness::start(
        false,
        admin,
        DashboardConfig {
            enabled: false,
            ..DashboardConfig::default()
        },
    )
    .await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let me = harness.get("/api/v1/auth/me").await;
    assert_eq!(me.status, 200);
    assert_eq!(me.json["oidc"], json!(true), "{}", me.json);

    // Login starts PKCE redirect with tx cookie.
    let login = client
        .get(format!("{}/api/v1/auth/oidc/login", harness.base))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 302);
    let location = login.headers()["location"]
        .to_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        location.starts_with(&format!("{issuer}/authorize")),
        "{location}"
    );
    let tx_cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    assert!(tx_cookie.starts_with("vaelway_oidc_tx="), "{tx_cookie}");

    let auth_json: Value = client
        .get(&location)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let state = auth_json["state"].as_str().unwrap();

    let callback = client
        .get(format!(
            "{}/api/v1/auth/oidc/callback?code=test-code&state={state}",
            harness.base
        ))
        .header("cookie", &tx_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), 302, "callback status");
    assert_eq!(
        callback.headers()["location"].to_str().unwrap_or_default(),
        "/ui"
    );
    let mut session_cookie = String::new();
    for value in callback.headers().get_all("set-cookie") {
        let text = value.to_str().unwrap_or_default();
        if text.starts_with("vaelway_session=") {
            session_cookie = text.split(';').next().unwrap_or_default().trim().to_owned();
        }
    }
    assert!(
        session_cookie.starts_with("vaelway_session="),
        "{session_cookie}"
    );

    // Session cookie works on protected endpoints.
    let status = client
        .get(format!("{}/api/v1/status", harness.base))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), 200);

    // Audit log contains auth.login_oidc.
    let audit = client
        .get(format!("{}/api/v1/audit?limit=50", harness.base))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(audit.status(), 200);
    let audit_text = audit.text().await.unwrap();
    assert!(audit_text.contains("auth.login_oidc"), "{audit_text}");

    harness.shutdown().await;

    // MED-01: the same session cookie (persistent session_secret) must be
    // rejected after restart when admin.oidc is removed, disabled, or its
    // issuer/client_id/groups_claim changes; accepted unchanged.
    let dash = DashboardConfig {
        enabled: false,
        ..DashboardConfig::default()
    };
    let with_bearer = |mut a: AdminConfig| {
        a.bearer_tokens = vec![SecretString::new("super-secret-token")];
        a
    };
    // Positive control: identical config still accepts the cookie.
    {
        let h2 = Harness::start(false, admin_template.clone(), dash.clone()).await;
        let st = client
            .get(format!("{}/api/v1/status", h2.base))
            .header("cookie", &session_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            st.status(),
            200,
            "unchanged oidc config must accept session"
        );
        h2.shutdown().await;
    }
    let oidc_base = admin_template.oidc.clone().unwrap();
    let variants: Vec<AdminConfig> = vec![
        with_bearer(AdminConfig {
            oidc: None,
            ..admin_template.clone()
        }),
        with_bearer(AdminConfig {
            oidc: Some(OidcConfig {
                enabled: false,
                ..oidc_base.clone()
            }),
            ..admin_template.clone()
        }),
        with_bearer(AdminConfig {
            oidc: Some(OidcConfig {
                issuer: "http://127.0.0.1:9".into(),
                ..oidc_base.clone()
            }),
            ..admin_template.clone()
        }),
        with_bearer(AdminConfig {
            oidc: Some(OidcConfig {
                client_id: "other-client".into(),
                ..oidc_base.clone()
            }),
            ..admin_template.clone()
        }),
        with_bearer(AdminConfig {
            oidc: Some(OidcConfig {
                groups_claim: "roles".into(),
                ..oidc_base
            }),
            ..admin_template.clone()
        }),
    ];
    for (idx, variant) in variants.into_iter().enumerate() {
        let h2 = Harness::start(false, variant, dash.clone()).await;
        let st = client
            .get(format!("{}/api/v1/status", h2.base))
            .header("cookie", &session_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            st.status(),
            401,
            "variant {idx} must reject stale oidc session"
        );
        h2.shutdown().await;
    }
    drop(server);
}

#[tokio::test]
async fn auth_and_oidc_errors_use_error_envelope() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // No OIDC configured: login/callback must be enveloped 404s, wrong
    // password an enveloped 401.
    let harness = Harness::start(false, password_admin(), DashboardConfig::default()).await;
    let wrong = harness
        .send(
            "POST",
            "/api/v1/auth/login",
            &json!({"username": "admin", "password": "wrong"}),
        )
        .await;
    assert_eq!(wrong.status, 401);
    assert_eq!(wrong.json["error"]["code"], "unauthorized");

    for path in ["/api/v1/auth/oidc/login", "/api/v1/auth/oidc/callback"] {
        let response = harness
            .client
            .get(format!("{}{path}", harness.base))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 404, "{path}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "not_found", "{path}: {body}");
    }
    harness.shutdown().await;

    // No users configured: password login is an enveloped 404.
    let harness = Harness::start(
        false,
        AdminConfig {
            enabled: true,
            bearer_tokens: vec![SecretString::new("correct-token")],
            ..AdminConfig::default()
        },
        DashboardConfig::default(),
    )
    .await;
    let login = harness
        .send(
            "POST",
            "/api/v1/auth/login",
            &json!({"username": "admin", "password": "x"}),
        )
        .await;
    assert_eq!(login.status, 404);
    assert_eq!(login.json["error"]["code"], "not_found");
    harness.shutdown().await;
}

#[tokio::test]
async fn ip_list_entries_rejects_out_of_range_limit() {
    use vaelway_admin::external::vaelway_core::ip_lists::IpListSourceKind;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let harness = Harness::start(
        false,
        AdminConfig {
            enabled: true,
            bearer_tokens: vec![SecretString::new("correct-token")],
            ..AdminConfig::default()
        },
        DashboardConfig {
            enabled: false,
            ..DashboardConfig::default()
        },
    )
    .await;
    harness
        .state
        .ip_lists
        .upsert_list("bans", IpListSourceKind::Api, 10, false);
    for limit in [0, 1001] {
        let result = harness
            .authed(
                &format!("/api/v1/ip-lists/bans/entries?limit={limit}"),
                "correct-token",
            )
            .await;
        assert_eq!(result.status, 400, "limit={limit}: {}", result.json);
        assert_eq!(result.json["error"]["code"], "bad_request");
    }
    let ok = harness
        .authed("/api/v1/ip-lists/bans/entries?limit=1000", "correct-token")
        .await;
    assert_eq!(ok.status, 200);
    harness.shutdown().await;
}

#[test]
fn admin_with_oidc_client_preserved_after_with_jwks_cache() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let deployments = Arc::new(DeploymentManager::in_memory());
    let mut config = sample_config();
    config
        .admin
        .bearer_tokens
        .push(SecretString::new("super-secret-token"));
    let book = Arc::new(Mutex::new(Vec::new()));
    let state = AdminState::try_new(
        AdminConfig {
            enabled: true,
            bearer_tokens: vec![SecretString::new("correct-token")],
            ..AdminConfig::default()
        },
        DashboardConfig::default(),
        AdminDependencies {
            runtime: Arc::new(FakeRuntime {
                config: Mutex::new(config),
                deployments: Arc::clone(&deployments),
            }),
            proxy_status: Arc::new(FakeProxy {
                started_at: OffsetDateTime::now_utc(),
                listening: Arc::new(AtomicBool::new(true)),
            }),
            deployments,
            health_checker: Arc::new(FakeHealth {
                healthy: Arc::new(AtomicBool::new(false)),
            }),
            cert_store: Arc::new(FakeCerts {
                book: Arc::clone(&book),
            }),
            acme: Arc::new(FakeAcme { book }),
            metrics: PrometheusRecorder::new().handle(),
            audit: Arc::new(VaelwayAuditLog::new(None, "vaelway-admin").expect("audit")),
            ready: Arc::new(AtomicBool::new(false)),
            started_at: OffsetDateTime::now_utc(),
        },
    )
    .expect("admin state");
    let custom = Arc::new(vaelway_admin::external::vaelway_tls::oidc::OidcClient::new(
        Arc::new(vaelway_admin::external::vaelway_tls::jwt::JwksCache::new(
            None,
        )),
    ));
    let cache = Arc::new(vaelway_admin::external::vaelway_tls::jwt::JwksCache::new(
        None,
    ));
    let state = state
        .with_oidc_client(custom.clone())
        .with_jwks_cache(cache);
    assert!(Arc::ptr_eq(&state.oidc_client(), &custom));
}
