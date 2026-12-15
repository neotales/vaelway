//! Real local HTTP exchanges for every built-in DNS-01 provider.

use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::pkcs8::EncodePrivateKey as _;
use rsa::signature::Verifier as _;
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use vaelway_core::config::{AcmeDnsConfig, VaelwayConfig};
use vaelway_core::types::REDACTED_SENTINEL;
use vaelway_tls::dns::{
    AwsCredentials, Dns01Record, build_dns01_provider, dns01_fqdn, dns01_txt_value, sign_aws_sigv4,
};

fn configs() -> Vec<Value> {
    vec![
        json!({"provider":"cloudflare","api_token":"cf-token"}),
        json!({"provider":"porkbun","api_key":"pk","secret_api_key":"ps"}),
        json!({"provider":"route53","access_key_id":"AKIDEXAMPLE","secret_access_key":"secret","session_token":"session"}),
        json!({"provider":"azure_dns","subscription_id":"sub","resource_group":"rg","zone_name":"example.com","tenant_id":"tenant","client_id":"client","client_secret":"az-secret"}),
        json!({"provider":"google_cloud_dns","project":"project","managed_zone":"zone","access_token":"gcp-token"}),
    ]
}

#[test]
fn dns01_names_and_rfc8555_digest() {
    // Independently calculated SHA-256/base64url vector for the RFC 8555 §8.4 algorithm.
    assert_eq!(
        dns01_txt_value("token.thumbprint"),
        "61rBZ_4knHblO0MNoxFsXZ_eTFUHum0B6IVRbhvUn5I"
    );
    assert_eq!(dns01_fqdn("*.example.com"), "_acme-challenge.example.com");
    assert_eq!(dns01_fqdn("EXAMPLE.COM."), "_acme-challenge.example.com");
}

#[test]
fn all_provider_credentials_validate_redact_and_preserve() {
    for provider in configs() {
        let live: VaelwayConfig = serde_json::from_value(json!({"acme":{"enabled":true,"agree_tos":true,"email":"ops@example.com","challenge":"dns01","dns":provider}})).unwrap();
        live.validate().unwrap();
        let dns = live.acme.dns.as_ref().unwrap();
        assert_eq!(dns.ttl, 60);
        assert_eq!(dns.propagation_delay.as_duration().as_secs(), 5);
        let mut public: VaelwayConfig = serde_json::from_value(live.redacted_json()).unwrap();
        assert!(public.validate().is_err());
        public.preserve_redacted_secrets_from(&live);
        assert_eq!(public, live);
        // Every configured secret, including optional STS/client-secret fields, is rejected independently.
        let raw = provider.as_object().unwrap();
        for (name, value) in raw {
            if name.contains("token") || name.contains("key") || name == "client_secret" {
                assert!(value.is_string());
                for invalid in ["", " ", REDACTED_SENTINEL] {
                    let mut changed = provider.clone();
                    changed[name] = json!(invalid);
                    let cfg: VaelwayConfig = serde_json::from_value(json!({"acme":{"enabled":true,"agree_tos":true,"email":"ops@example.com","challenge":"dns-01","dns":changed}})).unwrap();
                    assert!(cfg.validate().is_err(), "{name}");
                }
            }
        }
    }
    for provider in [
        json!({"provider":"azure","subscription_id":"s","resource_group":"r","zone_name":"example.com","access_token":"a","client_secret":"extra"}),
        json!({"provider":"gcp","project":"p","managed_zone":"z","service_account_json":"inline","access_token":"direct"}),
    ] {
        let live: VaelwayConfig = serde_json::from_value(json!({"acme":{"enabled":true,"agree_tos":true,"email":"ops@example.com","challenge":"dns-01","dns":provider}})).unwrap();
        let mut public: VaelwayConfig = serde_json::from_value(live.redacted_json()).unwrap();
        public.preserve_redacted_secrets_from(&live);
        assert_eq!(public, live);
        live.validate().unwrap();
        let mut public: VaelwayConfig = serde_json::from_value(live.redacted_json()).unwrap();
        public.acme.enabled = false;
        assert!(public.validate().is_err());
    }
    let missing: VaelwayConfig = serde_json::from_value(json!({"acme":{"enabled":true,"agree_tos":true,"email":"ops@example.com","challenge":"dns-01"}})).unwrap();
    assert!(missing.validate().is_err());
    for provider in [
        json!({"provider":"azure","subscription_id":"s","resource_group":"r","zone_name":"z"}),
        json!({"provider":"gcp_dns","project":"p","managed_zone":"z"}),
    ] {
        let cfg: VaelwayConfig = serde_json::from_value(json!({"acme":{"enabled":true,"agree_tos":true,"email":"ops@example.com","challenge":"dns-01","dns":provider}})).unwrap();
        assert!(cfg.validate().is_err());
    }
}

#[test]
fn schema_documents_seven_providers_and_dns01() {
    let schema = vaelway_core::schema::vaelway_config_json_schema();
    assert!(
        schema["$defs"]["AcmeConfig"]["properties"]["challenge"]["enum"]
            .as_array()
            .unwrap()
            .contains(&json!("dns-01"))
    );
    assert_eq!(
        schema["$defs"]["AcmeDnsConfig"]["oneOf"]
            .as_array()
            .unwrap()
            .len(),
        7
    );
}

#[test]
fn sigv4_deterministic_vector() {
    let headers = sign_aws_sigv4(
        &reqwest::Method::GET,
        "https://iam.amazonaws.com/?Version=2010-05-08&Action=ListUsers",
        b"",
        &AwsCredentials {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
        },
        "us-east-1",
        "iam",
        "20150830T123600Z",
    )
    .unwrap();
    assert_eq!(
        headers["x-amz-content-sha256"],
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // Independent Python hashlib/hmac calculation, including the signed payload-hash header.
    assert_eq!(
        headers["authorization"],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=65f031d93b4631aedf16a8f7f830cdc8ce2bc5276c307b5a2cc2143d4b68e323"
    );
}

#[derive(Default)]
struct Mock {
    calls: Mutex<Vec<(String, String, Value)>>,
    records: Mutex<Option<Value>>,
    public_key: Option<rsa::PublicKey>,
    token_url: Mutex<String>,
    token_calls: Mutex<usize>,
}

fn client() -> reqwest::Client {
    let tls =
        vaelway_tls::build_upstream_tls_config(&vaelway_core::config::UpstreamTlsConfig::default())
            .unwrap();
    reqwest::Client::builder()
        .tls_backend_preconfigured((*tls).clone())
        .build()
        .unwrap()
}

async fn start(state: Arc<Mock>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    *state.token_url.lock().unwrap() = format!("{base}/token");
    let router = Router::new().fallback(mock).with_state(state);
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (base, task)
}

#[allow(clippy::too_many_lines)]
async fn mock(State(state): State<Arc<Mock>>, request: Request) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let headers = request.headers().clone();
    let bytes = to_bytes(request.into_body(), 100_000).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    state
        .calls
        .lock()
        .unwrap()
        .push((method.clone(), format!("{path}?{query}"), body.clone()));
    if path == "/zones" {
        assert_eq!(headers["authorization"], "Bearer cf-token");
        return Json(if query == "name=example.com" {
            json!({"success":true,"result":[{"id":"cf-zone"}]})
        } else {
            json!({"success":true,"result":[]})
        })
        .into_response();
    }
    if path == "/zones/cf-zone/dns_records" {
        assert_eq!(method, "POST");
        assert_eq!(body["name"], "_acme-challenge.sub.example.com");
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["content"], "digest");
        assert_eq!(body["ttl"], 60);
        return Json(json!({"success":true,"result":{"id":"cf-record"}})).into_response();
    }
    if path == "/zones/cf-zone/dns_records/cf-record" {
        assert_eq!(method, "DELETE");
        return Json(json!({"success":true})).into_response();
    }
    if path.starts_with("/dns/create/") || path.starts_with("/dns/delete/") {
        assert_eq!(method, "POST");
        assert_eq!(body["apikey"], "pk");
        assert_eq!(body["secretapikey"], "ps");
        if path.contains("/create/") {
            assert_eq!(path, "/dns/create/example.com");
            assert_eq!(body["ttl"], "600");
            assert_eq!(body["name"], "_acme-challenge.sub");
            return Json(json!({"status":"SUCCESS","id":"pk-record"})).into_response();
        }
        assert_eq!(path, "/dns/delete/example.com/pk-record");
        return Json(json!({"status":"SUCCESS"})).into_response();
    }
    if path.starts_with("/2013-04-01/") {
        assert_eq!(headers["x-amz-security-token"], "session");
        let url = format!(
            "http://{}{}{}",
            headers["host"].to_str().unwrap(),
            path,
            if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            }
        );
        let expected = sign_aws_sigv4(
            &method.parse().unwrap(),
            &url,
            &bytes,
            &AwsCredentials {
                access_key_id: "AKIDEXAMPLE",
                secret_access_key: "secret",
                session_token: Some("session"),
            },
            "us-east-1",
            "route53",
            headers["x-amz-date"].to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(headers["authorization"], expected["authorization"]);
        if path.ends_with("hostedzonesbyname") {
            return "<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/WRONG</Id><Name>other.com.</Name></HostedZone><HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>".into_response();
        }
        assert_eq!(path, "/2013-04-01/hostedzone/Z123/rrset/");
        let xml = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(xml.contains("<Type>TXT</Type>"));
        assert!(xml.contains("<Value>&quot;digest&quot;</Value>"));
        if xml.contains("<Action>UPSERT</Action>") {
            *state.records.lock().unwrap() = Some(json!(xml));
        } else {
            assert!(xml.contains("<Action>DELETE</Action>"));
            let previous = state
                .records
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .as_str()
                .unwrap()
                .replace("UPSERT", "DELETE");
            assert_eq!(xml, previous);
        }
        return "<ChangeResourceRecordSetsResponse/>".into_response();
    }
    if path.ends_with("/oauth2/v2.0/token") || path == "/token" {
        *state.token_calls.lock().unwrap() += 1;
        let form: HashMap<_, _> = reqwest::Url::parse(&format!(
            "http://localhost/?{}",
            String::from_utf8(bytes.to_vec()).unwrap()
        ))
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
        if path == "/token" {
            assert_eq!(
                form["grant_type"],
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            );
            let parts: Vec<_> = form["assertion"].split('.').collect();
            assert_eq!(parts.len(), 3);
            let header: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
            assert_eq!(header["alg"], "RS256");
            let claims: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
            assert_eq!(claims["iss"], "test@example.iam.gserviceaccount.com");
            assert_eq!(claims["aud"], *state.token_url.lock().unwrap());
            assert_eq!(
                claims["scope"],
                "https://www.googleapis.com/auth/ndev.clouddns.readwrite"
            );
            assert_eq!(
                claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
                3600
            );
            assert!(
                (time::OffsetDateTime::now_utc().unix_timestamp()
                    - claims["iat"].as_i64().unwrap())
                .abs()
                    < 10
            );
            let verifier =
                rsa::pkcs1v15::VerifyingKey::<Sha256>::new(state.public_key.clone().unwrap());
            let sig = rsa::pkcs1v15::Signature::try_from(
                URL_SAFE_NO_PAD.decode(parts[2]).unwrap().as_slice(),
            )
            .unwrap();
            verifier
                .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
                .unwrap();
        } else {
            assert_eq!(path, "/tenant/oauth2/v2.0/token");
            assert_eq!(form["grant_type"], "client_credentials");
            assert_eq!(form["client_id"], "client");
            assert_eq!(form["client_secret"], "az-secret");
            assert_eq!(form["scope"], "https://management.azure.com/.default");
        }
        return Json(json!({"access_token":"minted","expires_in":3600})).into_response();
    }
    assert_eq!(headers["authorization"], "Bearer minted");
    if path.contains("/Microsoft.Network/") {
        assert_eq!(
            path,
            "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/dnsZones/example.com/TXT/_acme-challenge.sub"
        );
        assert_eq!(query, "api-version=2018-05-01");
        let mut records = state.records.lock().unwrap();
        return match method.as_str() {
            "GET" => records.clone().map_or_else(
                || StatusCode::NOT_FOUND.into_response(),
                |v| Json(v).into_response(),
            ),
            "PUT" => {
                *records = Some(body.clone());
                Json(body).into_response()
            }
            "DELETE" => {
                *records = None;
                StatusCode::NO_CONTENT.into_response()
            }
            _ => panic!("unexpected Azure method"),
        };
    }
    if path == "/dns/v1/projects/project/managedZones/zone/rrsets" {
        assert_eq!(method, "GET");
        assert_eq!(query, "name=_acme-challenge.sub.example.com.&type=TXT");
        let sets: Vec<_> = state.records.lock().unwrap().clone().into_iter().collect();
        return Json(json!({"rrsets":sets})).into_response();
    }
    if path == "/dns/v1/projects/project/managedZones/zone/changes" {
        assert_eq!(method, "POST");
        let mut records = state.records.lock().unwrap();
        let deletions: Vec<_> = records.clone().into_iter().collect();
        assert_eq!(body["deletions"], json!(deletions));
        *records = body["additions"].as_array().unwrap().first().cloned();
        return Json(json!({"id":"change","status":"done"})).into_response();
    }
    panic!("unexpected request {method} {path}");
}

fn record(value: &str) -> Dns01Record {
    Dns01Record {
        fqdn: dns01_fqdn("sub.example.com"),
        domain: "sub.example.com".into(),
        value: value.into(),
        ttl: 60,
    }
}

async fn simple(index: usize) {
    let state = Arc::new(Mock::default());
    let (base, task) = start(state.clone()).await;
    let mut cfg = configs()[index].clone();
    cfg["api_base_url"] = json!(base);
    let cfg: AcmeDnsConfig = serde_json::from_value(cfg).unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let handle = provider.present(&record("digest")).await.unwrap();
    provider.cleanup(&handle).await.unwrap();
    let calls = state.calls.lock().unwrap();
    assert!(calls.len() >= 2);
    if index == 0 {
        assert_eq!(calls.len(), 4);
    }
    if index == 2 {
        assert!(state.records.lock().unwrap().is_none());
    }
    task.abort();
}

#[tokio::test]
async fn cloudflare_discovers_parent_zone_creates_and_deletes() {
    simple(0).await;
}
#[tokio::test]
async fn porkbun_clamps_ttl_creates_and_deletes() {
    simple(1).await;
}
#[tokio::test]
async fn route53_signed_discovery_upsert_and_exact_delete() {
    simple(2).await;
}

#[tokio::test]
async fn azure_oauth_multivalue_partial_cleanup_and_final_delete() {
    let state = Arc::new(Mock::default());
    let (base, task) = start(state.clone()).await;
    let mut cfg = configs()[3].clone();
    cfg["api_base_url"] = json!(base);
    cfg["token_base_url"] = json!(base);
    let cfg: AcmeDnsConfig = serde_json::from_value(cfg).unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let first = record("first");
    let second = record("second");
    let (a, b) = tokio::join!(provider.present(&first), provider.present(&second));
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(
        state.records.lock().unwrap().as_ref().unwrap()["properties"]["TXTRecords"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    provider.cleanup(&a).await.unwrap();
    assert_eq!(
        state.records.lock().unwrap().as_ref().unwrap()["properties"]["TXTRecords"],
        json!([{"value":["second"]}])
    );
    provider.cleanup(&b).await.unwrap();
    assert!(state.records.lock().unwrap().is_none());
    assert_eq!(*state.token_calls.lock().unwrap(), 1);
    task.abort();
}

#[tokio::test]
async fn google_rsa2048_jwt_oauth_changes_merge_and_cleanup() {
    let private =
        tokio::task::spawn_blocking(|| rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
            .await
            .unwrap();
    let der = private.to_pkcs8_der().unwrap();
    let pem = neotales_x509::pem::encode("PRIVATE KEY", der.as_bytes()).unwrap();
    let state = Arc::new(Mock {
        public_key: Some(private.to_public_key()),
        ..Default::default()
    });
    let (base, task) = start(state.clone()).await;
    let cfg: AcmeDnsConfig = serde_json::from_value(json!({
        "provider":"google_cloud_dns","project":"project","managed_zone":"zone",
        "service_account_json":json!({"client_email":"test@example.iam.gserviceaccount.com","private_key":pem}).to_string(),
        "api_base_url":base,"token_url":format!("{base}/token")
    })).unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let a = provider.present(&record("first")).await.unwrap();
    let b = provider.present(&record("second")).await.unwrap();
    assert_eq!(
        state.records.lock().unwrap().as_ref().unwrap()["rrdatas"],
        json!(["\"first\"", "\"second\""])
    );
    provider.cleanup(&a).await.unwrap();
    assert_eq!(
        state.records.lock().unwrap().as_ref().unwrap()["rrdatas"],
        json!(["\"second\""])
    );
    provider.cleanup(&b).await.unwrap();
    assert!(state.records.lock().unwrap().is_none());
    assert_eq!(*state.token_calls.lock().unwrap(), 1);
    task.abort();
}

type HookCall = (String, HashMap<String, String>, Value);

#[derive(Default)]
struct HookMock {
    calls: Mutex<Vec<HookCall>>,
}

async fn start_hook(state: Arc<HookMock>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route(
            "/present",
            axum::routing::post({
                let state = state.clone();
                move |request: Request| {
                    let state = state.clone();
                    async move { hook_handler(state, request, "present").await }
                }
            }),
        )
        .route(
            "/cleanup",
            axum::routing::post({
                let state = state.clone();
                move |request: Request| {
                    let state = state.clone();
                    async move { hook_handler(state, request, "cleanup").await }
                }
            }),
        )
        .route(
            "/redirect",
            axum::routing::post(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/present".to_owned())],
                    "Bearer super-secret-token",
                )
                    .into_response()
            }),
        );
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (base, task)
}

async fn hook_handler(state: Arc<HookMock>, request: Request, kind: &str) -> Response {
    let headers: HashMap<String, String> = request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect();
    let bytes = to_bytes(request.into_body(), 100_000).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    state
        .calls
        .lock()
        .unwrap()
        .push((kind.to_owned(), headers, body));
    if kind == "present" {
        Json(json!({"record_id": "rec-123"})).into_response()
    } else {
        Json(json!({"ok": true})).into_response()
    }
}

#[tokio::test]
async fn httpreq_present_cleanup_auth_redirect_and_ssrf() {
    let state = Arc::new(HookMock::default());
    let (base, task) = start_hook(state.clone()).await;
    let cfg: AcmeDnsConfig = serde_json::from_value(json!({
        "provider":"httpreq","endpoint":base,
        "allow_insecure_http":true,"allow_private_ips":true,
        "auth_token":"Bearer super-secret-token",
        "headers":{"X-API-Key":"hook-secret-key"}
    }))
    .unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let handle = provider.present(&record("digest")).await.unwrap();
    assert_eq!(handle.provider_record_id.as_deref(), Some("rec-123"));
    provider.cleanup(&handle).await.unwrap();
    {
        let calls = state.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "present");
        assert_eq!(calls[0].2["fqdn"], "_acme-challenge.sub.example.com.");
        assert_eq!(calls[0].2["domain"], "sub.example.com");
        assert_eq!(calls[0].2["value"], "digest");
        assert_eq!(calls[0].2["ttl"], 60);
        assert_eq!(calls[0].1["authorization"], "Bearer super-secret-token");
        assert_eq!(calls[0].1["x-api-key"], "hook-secret-key");
        assert_eq!(calls[1].0, "cleanup");
        assert_eq!(calls[1].2["fqdn"], "_acme-challenge.sub.example.com.");
        assert_eq!(calls[1].2["record_id"], "rec-123");
        assert_eq!(calls[1].2["value"], "digest");
    }
    let cfg: AcmeDnsConfig = serde_json::from_value(json!({
        "provider":"httpreq","present_url":format!("{base}/redirect"),"cleanup_url":format!("{base}/cleanup"),
        "allow_insecure_http":true,"allow_private_ips":true,
        "auth_token":"Bearer super-secret-token"
    }))
    .unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let err = provider
        .present(&record("digest"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("302"), "{err}");
    assert!(!err.contains("super-secret-token"), "{err}");
    let cfg: AcmeDnsConfig = serde_json::from_value(json!({
        "provider":"httpreq","endpoint":"http://169.254.169.254/latest",
        "allow_insecure_http":true,"allow_private_ips":true,
        "auth_token":"Bearer super-secret-token"
    }))
    .unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let err = provider
        .present(&record("digest"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("blocked"), "{err}");
    assert!(!err.contains("super-secret-token"), "{err}");
    task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn exec_hook_no_shell_env_clear_handle_and_timeout() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let record_path = dir.path().join("record.txt");
    let pwn_path = dir.path().join("pwned");
    let script = dir.path().join("hook.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         {\n\
         printf 'action=%s\\n' \"${VAELWAY_DNS_ACTION:-<unset>}\"\n\
         printf 'fqdn=%s\\n' \"${VAELWAY_DNS_FQDN:-<unset>}\"\n\
         printf 'domain=%s\\n' \"${VAELWAY_DNS_DOMAIN:-<unset>}\"\n\
         printf 'value=%s\\n' \"${VAELWAY_DNS_VALUE:-<unset>}\"\n\
         printf 'ttl=%s\\n' \"${VAELWAY_DNS_TTL:-<unset>}\"\n\
         printf 'handle=%s\\n' \"${VAELWAY_DNS_HANDLE_ID:-<unset>}\"\n\
         printf 'parent=%s\\n' \"${HOME:-<unset>}\"\n\
         printf 'allowed=%s\\n' \"${PATH:-<unset>}\"\n\
         printf 'hook=%s\\n' \"${HOOK_TOKEN:-<unset>}\"\n\
         for a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done\n\
         } > \"$WU23_RECORD_FILE\"\n\
         if [ \"${VAELWAY_DNS_ACTION:-}\" = \"present\" ]; then printf 'rec-exec-9\\n'; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let shell_arg = format!("$(touch {})", pwn_path.display());
    let cfg: AcmeDnsConfig = serde_json::from_value(json!({
        "provider":"exec","program":script,"args":["static", shell_arg],
        "env_allowlist":["PATH"],
        "env":{"HOOK_TOKEN":"hook-secret-value","WU23_RECORD_FILE":record_path}
    }))
    .unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let mut rec = record(&format!("$(touch {})", pwn_path.display()));
    rec.value = format!("$(touch {})", pwn_path.display());
    let handle = provider.present(&rec).await.unwrap();
    assert_eq!(handle.provider_record_id.as_deref(), Some("rec-exec-9"));
    let text = std::fs::read_to_string(&record_path).unwrap();
    assert!(text.contains("action=present\n"), "{text}");
    assert!(
        text.contains("fqdn=_acme-challenge.sub.example.com\n"),
        "{text}"
    );
    assert!(text.contains("domain=sub.example.com\n"), "{text}");
    assert!(
        text.contains(&format!("value=$(touch {})\n", pwn_path.display())),
        "{text}"
    );
    assert!(text.contains("ttl=60\n"), "{text}");
    assert!(text.contains("parent=<unset>\n"), "{text}");
    assert!(
        text.contains(&format!(
            "allowed={}\n",
            std::env::var("PATH").unwrap_or_default()
        )),
        "{text}"
    );
    assert!(text.contains("hook=hook-secret-value\n"), "{text}");
    assert!(
        text.contains(&format!("arg=$(touch {})\n", pwn_path.display())),
        "{text}"
    );
    assert!(text.contains("arg=present\n"), "{text}");
    assert!(
        !pwn_path.exists(),
        "shell metacharacters must never execute"
    );
    provider.cleanup(&handle).await.unwrap();
    let text = std::fs::read_to_string(&record_path).unwrap();
    assert!(text.contains("action=cleanup\n"), "{text}");
    assert!(text.contains("handle=rec-exec-9\n"), "{text}");
    let hang = dir.path().join("hang.sh");
    std::fs::write(&hang, "#!/bin/sh\nsleep 30\n").unwrap();
    std::fs::set_permissions(&hang, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg: AcmeDnsConfig = serde_json::from_value(json!({
        "provider":"exec","program":hang,"timeout":"200ms"
    }))
    .unwrap();
    let provider = build_dns01_provider(&cfg, client()).unwrap();
    let started = std::time::Instant::now();
    let err = provider
        .present(&record("digest"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("timed out"), "{err}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}
