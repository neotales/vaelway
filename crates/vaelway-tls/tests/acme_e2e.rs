//! End-to-end integration test against a real local HTTPS RFC 8555 ACME mock server.
//!
//! Covers:
//! - ES256 JWS verification (`jwk` on `newAccount`, `kid` on subsequent requests)
//! - Replay-Nonce issuance + forced `badNonce` retry
//! - Live HTTP-01 challenge callback to Vaelway's HTTP challenge endpoint
//! - Live TLS-ALPN-01 (`acme-tls/1`) handshake checking `id-pe-acmeIdentifier` SHA-256 digest
//! - CSR parsing + signing with the test CA
//! - Persistence in `FileCertificateStore` + hot-swap into `DynamicCertResolver`
//! - Real `tokio-rustls` client verification against the issued certificate chain
//! - Automatic renewal of an expiring certificate via `AcmeManager::renew_all_due`

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use neotales_x509::{CertificateBuilder, DistinguishedName, KeyUsage, pem};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey as _;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};
use vaelway_core::config::{AcmeChallengeType, AcmeConfig, TlsConfig};
use vaelway_core::traits::{AcmeAdminController, AcmeChallengeHandler, CertificateStore};
use vaelway_tls::{
    ACME_TLS_ALPN, AcmeChallengeRegistry, AcmeClient, AcmeManager, DynamicCertResolver,
    FileCertificateStore, OID_ACME_IDENTIFIER, certified_key_from_pem,
};
use x509_parser::prelude::FromDer as _;

/// Minimal `axum::serve::Listener` adapter performing TLS termination via `tokio_rustls::TlsAcceptor`.
struct TlsServeListener {
    addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    _task: tokio::task::JoinHandle<()>,
}

impl TlsServeListener {
    async fn bind(addr: SocketAddr, acceptor: TlsAcceptor) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        let _ = tx.send((tls, peer)).await;
                    }
                });
            }
        });
        Ok(Self {
            addr: local_addr,
            rx,
            _task: task,
        })
    }
}

struct SendTlsStream(TlsStream<TcpStream>);

impl AsyncRead for SendTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SendTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl axum::serve::Listener for TlsServeListener {
    type Io = SendTlsStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some((stream, peer)) => (SendTlsStream(stream), peer),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.addr)
    }
}

#[derive(Clone)]
struct MockOrder {
    identifiers: Vec<MockIdentifier>,
    status: String,
    authz_ids: Vec<String>,
    cert_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MockIdentifier {
    #[serde(rename = "type")]
    id_type: String,
    value: String,
}

#[derive(Clone)]
struct MockAuthz {
    identifier: MockIdentifier,
    status: String,
    token: String,
    challenge_type: String,
}

struct MockAcmeState {
    dns_records: Mutex<HashMap<String, (String, String)>>,
    dns_presented: Mutex<Vec<(String, String)>>,
    dns_fail: AtomicBool,
    dns_trigger_fail: AtomicBool,
    base_url: String,
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_signing_key: SigningKey,
    http_challenge_addr: Option<SocketAddr>,
    tls_alpn_addr: Option<SocketAddr>,
    provider: Arc<CryptoProvider>,
    nonce_seq: AtomicU64,
    serial_seq: AtomicU64,
    force_bad_nonce_once: AtomicBool,
    leaf_validity_days: AtomicU64,
    nonces: Mutex<Vec<String>>,
    accounts: Mutex<HashMap<String, VerifyingKey>>,
    orders: Mutex<HashMap<String, MockOrder>>,
    authzs: Mutex<HashMap<String, MockAuthz>>,
    certs: Mutex<HashMap<String, String>>,
    last_jwk_thumbprint: Mutex<Option<String>>,
}

impl MockAcmeState {
    fn issue_nonce(&self) -> String {
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let nonce = format!("mock-nonce-{seq}");
        self.nonces.lock().unwrap().push(nonce.clone());
        nonce
    }

    fn take_nonce(&self, nonce: &str) -> bool {
        let mut guard = self.nonces.lock().unwrap();
        if let Some(pos) = guard.iter().position(|n| n == nonce) {
            guard.remove(pos);
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Deserialize)]
struct JwsEnvelope {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct JwsProtected {
    alg: String,
    nonce: String,
    url: String,
    jwk: Option<JwkEc>,
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwkEc {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

struct DecodedJws {
    protected: JwsProtected,
    payload: Vec<u8>,
}

type JwsErr = (StatusCode, String, String);

fn extract_verifying_key(
    state: &MockAcmeState,
    prot: &JwsProtected,
    allow_jwk: bool,
    fresh_nonce: &str,
) -> Result<VerifyingKey, JwsErr> {
    if allow_jwk {
        let jwk = prot.jwk.as_ref().ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "missing jwk".to_owned(),
                fresh_nonce.to_owned(),
            )
        })?;
        if jwk.kty != "EC" || jwk.crv != "P-256" {
            return Err((
                StatusCode::BAD_REQUEST,
                "unsupported jwk".to_owned(),
                fresh_nonce.to_owned(),
            ));
        }
        let x = URL_SAFE_NO_PAD.decode(&jwk.x).unwrap();
        let y = URL_SAFE_NO_PAD.decode(&jwk.y).unwrap();
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        VerifyingKey::from_sec1_bytes(&sec1).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("invalid EC point: {e}"),
                fresh_nonce.to_owned(),
            )
        })
    } else {
        let kid = prot.kid.as_ref().ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "missing kid".to_owned(),
                fresh_nonce.to_owned(),
            )
        })?;
        state
            .accounts
            .lock()
            .unwrap()
            .get(kid)
            .copied()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "unknown account kid".to_owned(),
                    fresh_nonce.to_owned(),
                )
            })
    }
}

fn verify_and_decode_jws(
    state: &MockAcmeState,
    expected_path: &str,
    body: &[u8],
    allow_jwk: bool,
) -> Result<(DecodedJws, VerifyingKey), JwsErr> {
    let fresh_nonce = state.issue_nonce();

    let env: JwsEnvelope = serde_json::from_slice(body).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("bad JWS JSON: {e}"),
            fresh_nonce.clone(),
        )
    })?;
    let prot_bytes = URL_SAFE_NO_PAD.decode(&env.protected).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("bad protected b64: {e}"),
            fresh_nonce.clone(),
        )
    })?;
    let prot: JwsProtected = serde_json::from_slice(&prot_bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("bad protected JSON: {e}"),
            fresh_nonce.clone(),
        )
    })?;

    if prot.alg != "ES256" {
        return Err((
            StatusCode::BAD_REQUEST,
            "expected alg ES256".to_owned(),
            fresh_nonce,
        ));
    }
    let expected_url = format!("{}{}", state.base_url, expected_path);
    if prot.url != expected_url {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "JWS url mismatch: got {} expected {}",
                prot.url, expected_url
            ),
            fresh_nonce,
        ));
    }

    if !state.take_nonce(&prot.nonce) {
        return Err((StatusCode::BAD_REQUEST, "badNonce".to_owned(), fresh_nonce));
    }

    let vk = extract_verifying_key(state, &prot, allow_jwk, &fresh_nonce)?;

    let sig_bytes = URL_SAFE_NO_PAD.decode(&env.signature).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("bad sig b64: {e}"),
            fresh_nonce.clone(),
        )
    })?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("bad P1363 sig: {e}"),
            fresh_nonce.clone(),
        )
    })?;
    let signing_input = format!("{}.{}", env.protected, env.payload);
    vk.verify(signing_input.as_bytes(), &sig).map_err(|e| {
        (
            StatusCode::UNAUTHORIZED,
            format!("ES256 verify failed: {e}"),
            fresh_nonce.clone(),
        )
    })?;

    let payload_bytes = if env.payload.is_empty() {
        Vec::new()
    } else {
        URL_SAFE_NO_PAD.decode(&env.payload).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("bad payload b64: {e}"),
                fresh_nonce.clone(),
            )
        })?
    };

    Ok((
        DecodedJws {
            protected: prot,
            payload: payload_bytes,
        },
        vk,
    ))
}

#[derive(Deserialize)]
struct NewOrderReq {
    identifiers: Vec<MockIdentifier>,
}

#[derive(Deserialize)]
struct FinalizeReq {
    csr: String,
}

fn acme_error_response(
    status: StatusCode,
    problem_type: &str,
    detail: &str,
    nonce: &str,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert("replay-nonce", HeaderValue::from_str(nonce).unwrap());
    let body = serde_json::json!({
        "type": problem_type,
        "detail": detail,
        "status": status.as_u16(),
    });
    (status, headers, Json(body)).into_response()
}

fn with_nonce_header(nonce: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("replay-nonce", HeaderValue::from_str(nonce).unwrap());
    headers
}

async fn handle_directory(State(state): State<Arc<MockAcmeState>>) -> impl IntoResponse {
    let headers = with_nonce_header(&state.issue_nonce());
    (
        headers,
        Json(serde_json::json!({
            "newNonce": format!("{}/new-nonce", state.base_url),
            "newAccount": format!("{}/new-account", state.base_url),
            "newOrder": format!("{}/new-order", state.base_url),
        })),
    )
}

async fn handle_new_nonce(State(state): State<Arc<MockAcmeState>>) -> impl IntoResponse {
    let mut headers = with_nonce_header(&state.issue_nonce());
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    (StatusCode::NO_CONTENT, headers)
}

async fn handle_new_account(State(state): State<Arc<MockAcmeState>>, body: Bytes) -> Response {
    let (decoded, vk) = match verify_and_decode_jws(&state, "/new-account", &body, true) {
        Ok(res) => res,
        Err((status, msg, nonce)) => {
            let ptype = if msg == "badNonce" {
                "urn:ietf:params:acme:error:badNonce"
            } else {
                "urn:ietf:params:acme:error:malformed"
            };
            return acme_error_response(status, ptype, &msg, &nonce);
        }
    };
    let jwk = decoded.protected.jwk.unwrap();
    let canonical = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk.crv, jwk.kty, jwk.x, jwk.y
    );
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    *state.last_jwk_thumbprint.lock().unwrap() = Some(thumbprint);

    let _parsed_payload: serde_json::Value =
        serde_json::from_slice(&decoded.payload).unwrap_or_default();
    let acct_url = format!("{}/account/1", state.base_url);
    state.accounts.lock().unwrap().insert(acct_url.clone(), vk);

    let mut headers = with_nonce_header(&state.issue_nonce());
    headers.insert("location", HeaderValue::from_str(&acct_url).unwrap());
    (
        StatusCode::CREATED,
        headers,
        Json(serde_json::json!({ "status": "valid" })),
    )
        .into_response()
}

async fn handle_new_order(State(state): State<Arc<MockAcmeState>>, body: Bytes) -> Response {
    // Force one badNonce error to exercise client retry logic!
    if state.force_bad_nonce_once.swap(false, Ordering::SeqCst) {
        let nonce = state.issue_nonce();
        return acme_error_response(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:badNonce",
            "simulated stale nonce for retry test",
            &nonce,
        );
    }

    let (decoded, _) = match verify_and_decode_jws(&state, "/new-order", &body, false) {
        Ok(res) => res,
        Err((status, msg, nonce)) => {
            let ptype = if msg == "badNonce" {
                "urn:ietf:params:acme:error:badNonce"
            } else {
                "urn:ietf:params:acme:error:malformed"
            };
            return acme_error_response(status, ptype, &msg, &nonce);
        }
    };

    let req: NewOrderReq =
        serde_json::from_slice(&decoded.payload).expect("valid newOrder payload");
    if req
        .identifiers
        .iter()
        .any(|identifier| identifier.value == "fail.example.test")
    {
        return acme_error_response(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:rejectedIdentifier",
            "test domain deliberately rejected",
            &state.issue_nonce(),
        );
    }
    let order_id = state.serial_seq.fetch_add(1, Ordering::Relaxed).to_string();

    let mut authz_ids = Vec::new();
    let mut authz_urls = Vec::new();
    for (idx, ident) in req.identifiers.iter().enumerate() {
        let aid = format!("{order_id}-{idx}");
        let token = format!("tok-{aid}");
        let chall_type = if state.tls_alpn_addr.is_none() && state.http_challenge_addr.is_none() {
            "dns-01"
        } else if state.tls_alpn_addr.is_some() {
            "tls-alpn-01"
        } else {
            "http-01"
        };
        state.authzs.lock().unwrap().insert(
            aid.clone(),
            MockAuthz {
                identifier: ident.clone(),
                status: "pending".to_owned(),
                token,
                challenge_type: chall_type.to_owned(),
            },
        );
        authz_urls.push(format!("{}/authz/{aid}", state.base_url));
        authz_ids.push(aid);
    }

    let order = MockOrder {
        identifiers: req.identifiers.clone(),
        status: "pending".to_owned(),
        authz_ids,
        cert_id: None,
    };
    state.orders.lock().unwrap().insert(order_id.clone(), order);

    let mut headers = with_nonce_header(&state.issue_nonce());
    let order_url = format!("{}/order/{order_id}", state.base_url);
    headers.insert("location", HeaderValue::from_str(&order_url).unwrap());
    (
        StatusCode::CREATED,
        headers,
        Json(serde_json::json!({
            "status": "pending",
            "identifiers": req.identifiers,
            "authorizations": authz_urls,
            "finalize": format!("{}/finalize/{order_id}", state.base_url),
        })),
    )
        .into_response()
}

async fn handle_authz(
    State(state): State<Arc<MockAcmeState>>,
    AxumPath(aid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let path = format!("/authz/{aid}");
    if let Err((status, msg, nonce)) = verify_and_decode_jws(&state, &path, &body, false) {
        return acme_error_response(status, "urn:ietf:params:acme:error:malformed", &msg, &nonce);
    }

    let authz = state.authzs.lock().unwrap().get(&aid).cloned().unwrap();
    let wildcard = authz.identifier.value.starts_with("*.");
    let mut identifier = authz.identifier.clone();
    if authz.challenge_type == "dns-01" {
        identifier.value = identifier.value.trim_start_matches("*.").into();
    }
    let headers = with_nonce_header(&state.issue_nonce());
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "identifier": identifier,
            "wildcard": wildcard,
            "status": authz.status,
            "challenges": [{
                "type": "dns-persist-01",
                "url": format!("{}/extension/{aid}", state.base_url),
                "status": "pending",
            }, {
                "type": if authz.challenge_type == "http-01" { "dns-01" } else { "http-01" },
                "url": format!("{}/other/{aid}", state.base_url),
                "token": "other-token",
                "status": "pending",
            }, {
                "type": authz.challenge_type,
                "url": format!("{}/chall/{aid}", state.base_url),
                "token": authz.token,
                "status": if authz.status == "valid" { "valid" } else { "pending" },
            }],
        })),
    )
        .into_response()
}

async fn handle_challenge(
    State(state): State<Arc<MockAcmeState>>,
    AxumPath(aid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let path = format!("/chall/{aid}");
    if let Err((status, msg, nonce)) = verify_and_decode_jws(&state, &path, &body, false) {
        return acme_error_response(status, "urn:ietf:params:acme:error:malformed", &msg, &nonce);
    }

    let authz = state.authzs.lock().unwrap().get(&aid).cloned().unwrap();
    let thumbprint = state
        .last_jwk_thumbprint
        .lock()
        .unwrap()
        .clone()
        .expect("thumbprint recorded");
    let expected_key_auth = format!("{}.{}", authz.token, thumbprint);
    if authz.challenge_type == "dns-01" && state.dns_trigger_fail.load(Ordering::SeqCst) {
        return acme_error_response(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:acme:error:unauthorized",
            "forced challenge trigger failure",
            &state.issue_nonce(),
        );
    }

    let validated = if authz.challenge_type == "dns-01" {
        let fqdn = vaelway_tls::dns::dns01_fqdn(&authz.identifier.value);
        let expected = vaelway_tls::dns::dns01_txt_value(&expected_key_auth);
        state
            .dns_records
            .lock()
            .unwrap()
            .values()
            .any(|(name, value)| name == &fqdn && value == &expected)
            && !state.dns_fail.load(Ordering::SeqCst)
    } else if authz.challenge_type == "http-01" {
        let addr = state.http_challenge_addr.expect("http addr configured");
        let url = format!("http://{addr}/.well-known/acme-challenge/{}", authz.token);
        let tls_cfg = vaelway_tls::build_upstream_tls_config_with_provider(
            &vaelway_core::config::UpstreamTlsConfig::default(),
            Arc::clone(&state.provider),
        )
        .unwrap();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls_cfg).clone())
            .build()
            .unwrap();
        let resp = client
            .get(&url)
            .send()
            .await
            .expect("dial HTTP-01 endpoint");
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.expect("read HTTP-01 body");
        text == expected_key_auth
    } else {
        let addr = state.tls_alpn_addr.expect("tls-alpn addr configured");
        verify_live_tls_alpn01(
            addr,
            &authz.identifier.value,
            &expected_key_auth,
            Arc::clone(&state.provider),
        )
        .await
    };

    {
        let mut guard = state.authzs.lock().unwrap();
        let entry = guard.get_mut(&aid).unwrap();
        entry.status = if validated {
            "valid".to_owned()
        } else {
            "invalid".to_owned()
        };
    }

    let headers = with_nonce_header(&state.issue_nonce());
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "type": authz.challenge_type,
            "url": format!("{}/chall/{aid}", state.base_url),
            "token": authz.token,
            "status": if validated { "valid" } else { "invalid" },
        })),
    )
        .into_response()
}

async fn handle_order_get(
    State(state): State<Arc<MockAcmeState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let path = format!("/order/{oid}");
    if let Err((status, msg, nonce)) = verify_and_decode_jws(&state, &path, &body, false) {
        return acme_error_response(status, "urn:ietf:params:acme:error:malformed", &msg, &nonce);
    }

    let order = {
        let mut orders = state.orders.lock().unwrap();
        let order = orders.get_mut(&oid).unwrap();
        if order.status == "pending" {
            let authzs = state.authzs.lock().unwrap();
            let all_valid = order
                .authz_ids
                .iter()
                .all(|aid| authzs.get(aid).is_some_and(|a| a.status == "valid"));
            if all_valid {
                "ready".clone_into(&mut order.status);
            }
        }
        order.clone()
    };

    let authz_urls: Vec<String> = order
        .authz_ids
        .iter()
        .map(|aid| format!("{}/authz/{aid}", state.base_url))
        .collect();
    let cert_url = order
        .cert_id
        .as_ref()
        .map(|cid| format!("{}/cert/{cid}", state.base_url));
    let headers = with_nonce_header(&state.issue_nonce());
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "status": order.status,
            "identifiers": order.identifiers,
            "authorizations": authz_urls,
            "finalize": format!("{}/finalize/{oid}", state.base_url),
            "certificate": cert_url,
        })),
    )
        .into_response()
}

async fn handle_finalize(
    State(state): State<Arc<MockAcmeState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let path = format!("/finalize/{oid}");
    let (decoded, _) = match verify_and_decode_jws(&state, &path, &body, false) {
        Ok(res) => res,
        Err((status, msg, nonce)) => {
            return acme_error_response(
                status,
                "urn:ietf:params:acme:error:malformed",
                &msg,
                &nonce,
            );
        }
    };

    let req: FinalizeReq =
        serde_json::from_slice(&decoded.payload).expect("valid finalize payload");
    let csr_der = URL_SAFE_NO_PAD.decode(&req.csr).expect("valid CSR b64");

    let days = state.leaf_validity_days.load(Ordering::Relaxed);
    let serial = state.serial_seq.fetch_add(1, Ordering::Relaxed);
    let leaf_pem = sign_csr_with_test_ca(
        &csr_der,
        &state.ca_cert_der,
        &state.ca_signing_key,
        serial,
        days,
    );
    let chain_pem = format!("{leaf_pem}{}", state.ca_cert_pem);
    let cid = format!("cert-{serial}");
    state.certs.lock().unwrap().insert(cid.clone(), chain_pem);

    let order = {
        let mut orders = state.orders.lock().unwrap();
        let order = orders.get_mut(&oid).unwrap();
        "valid".clone_into(&mut order.status);
        order.cert_id = Some(cid.clone());
        order.clone()
    };

    let authz_urls: Vec<String> = order
        .authz_ids
        .iter()
        .map(|aid| format!("{}/authz/{aid}", state.base_url))
        .collect();
    let headers = with_nonce_header(&state.issue_nonce());
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({
            "status": "valid",
            "identifiers": order.identifiers,
            "authorizations": authz_urls,
            "finalize": format!("{}/finalize/{oid}", state.base_url),
            "certificate": format!("{}/cert/{cid}", state.base_url),
        })),
    )
        .into_response()
}

async fn handle_cert_download(
    State(state): State<Arc<MockAcmeState>>,
    AxumPath(cid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let path = format!("/cert/{cid}");
    if let Err((status, msg, nonce)) = verify_and_decode_jws(&state, &path, &body, false) {
        return acme_error_response(status, "urn:ietf:params:acme:error:malformed", &msg, &nonce);
    }

    let pem_chain = state.certs.lock().unwrap().get(&cid).cloned().unwrap();
    let mut headers = with_nonce_header(&state.issue_nonce());
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/pem-certificate-chain"),
    );
    (StatusCode::OK, headers, pem_chain).into_response()
}

/// Dials the live TLS-ALPN-01 (`acme-tls/1`) listener, captures the presented cert,
/// and verifies RFC 8737 `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`, critical = true).
async fn verify_live_tls_alpn01(
    addr: SocketAddr,
    domain: &str,
    expected_key_auth: &str,
    provider: Arc<CryptoProvider>,
) -> bool {
    #[derive(Debug)]
    struct CaptureVerifier {
        captured: Arc<Mutex<Option<Vec<u8>>>>,
        provider: Arc<CryptoProvider>,
    }

    impl rustls::client::danger::ServerCertVerifier for CaptureVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[rustls_pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            *self.captured.lock().unwrap() = Some(end_entity.as_ref().to_vec());
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General(
                "TLS-ALPN-01 test client negotiates TLS 1.3".to_owned(),
            ))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls_pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from(x509.public_key().raw);
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &spki,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let captured = Arc::new(Mutex::new(None));
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureVerifier {
            captured: Arc::clone(&captured),
            provider,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let stream = TcpStream::connect(addr)
        .await
        .expect("dial TLS-ALPN-01 listener");
    let server_name = ServerName::try_from(domain.to_owned()).expect("valid SNI");
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .expect("TLS-ALPN-01 handshake");
    assert_eq!(tls_stream.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN));

    let cert_der = captured.lock().unwrap().clone().expect("captured cert");
    let (_, x509) = x509_parser::parse_x509_certificate(&cert_der).expect("parse ALPN cert");
    let ext = x509
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == OID_ACME_IDENTIFIER)
        .expect("id-pe-acmeIdentifier present");
    assert!(ext.critical);
    let expected_digest = Sha256::digest(expected_key_auth.as_bytes());
    ext.value.len() == 34
        && ext.value[0] == 0x04
        && ext.value[1] == 0x20
        && ext.value[2..] == expected_digest[..]
}

/// Parses a PKCS#10 CSR and signs a real X.509 v3 leaf certificate preserving the CSR's SPKI & SANs.
fn sign_csr_with_test_ca(
    csr_der: &[u8],
    ca_cert_der: &[u8],
    ca_key: &SigningKey,
    serial: u64,
    validity_days: u64,
) -> String {
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
        .expect("parse PKCS#10 CSR");
    let (_, ca_cert) = x509_parser::parse_x509_certificate(ca_cert_der).expect("parse CA cert");

    let now = OffsetDateTime::now_utc();
    let not_before = now - Duration::minutes(5);
    let not_after = now + Duration::days(i64::try_from(validity_days).unwrap_or(30));

    // Locate SAN extension DER from CSR attributes
    let san_ext_raw = csr
        .certification_request_info
        .iter_attributes()
        .find_map(|attr| {
            if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(req) =
                attr.parsed_attribute()
            {
                req.extensions
                    .iter()
                    .find(|e| e.oid.to_id_string() == "2.5.29.17")
                    .map(|e| e.value.to_vec())
            } else {
                None
            }
        })
        .expect("CSR has SAN extension");

    let sig_alg_ecdsa_sha256 =
        der_seq(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let mut serial_bytes = serial.to_be_bytes().to_vec();
    while serial_bytes.len() > 1 && serial_bytes[0] == 0 {
        serial_bytes.remove(0);
    }
    if serial_bytes[0] & 0x80 != 0 {
        serial_bytes.insert(0, 0);
    }
    let serial_tlv = der_tlv(0x02, &serial_bytes);

    let mut validity_inner = der_utc_time(not_before);
    validity_inner.extend_from_slice(&der_utc_time(not_after));
    let validity_tlv = der_seq(&validity_inner);

    // Extensions: BasicConstraints(CA=false, critical), KeyUsage(digitalSignature|keyEncipherment, critical), EKU(serverAuth), SAN
    let mut exts = Vec::new();
    exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x00]));
    exts.extend_from_slice(&der_ext(
        &[0x55, 0x1d, 0x0f],
        true,
        &[0x03, 0x02, 0x05, 0xa0],
    ));
    exts.extend_from_slice(&der_ext(
        &[0x55, 0x1d, 0x25],
        false,
        &der_seq(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
    ));
    exts.extend_from_slice(&der_ext(&[0x55, 0x1d, 0x11], false, &san_ext_raw));

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // v3
    tbs.extend_from_slice(&serial_tlv);
    tbs.extend_from_slice(&sig_alg_ecdsa_sha256);
    tbs.extend_from_slice(ca_cert.subject().as_raw());
    tbs.extend_from_slice(&validity_tlv);
    tbs.extend_from_slice(csr.certification_request_info.subject.as_raw());
    tbs.extend_from_slice(csr.certification_request_info.subject_pki.raw);
    tbs.extend_from_slice(&der_tlv(0xa3, &der_seq(&exts)));
    let tbs_der = der_seq(&tbs);

    let sig: DerSignature = ca_key.sign(&tbs_der);
    let mut sig_bitstr = Vec::with_capacity(1 + sig.to_bytes().len());
    sig_bitstr.push(0x00);
    sig_bitstr.extend_from_slice(&sig.to_bytes());

    let mut cert_inner = tbs_der;
    cert_inner.extend_from_slice(&sig_alg_ecdsa_sha256);
    cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bitstr));
    let cert_der = der_seq(&cert_inner);

    pem::encode("CERTIFICATE", &cert_der).expect("encode signed leaf PEM")
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    if val.len() < 128 {
        out.push(u8::try_from(val.len()).unwrap());
    } else {
        let bytes = val.len().to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap();
        let octets = &bytes[first..];
        out.push(0x80 | u8::try_from(octets.len()).unwrap());
        out.extend_from_slice(octets);
    }
    out.extend_from_slice(val);
    out
}

fn der_seq(inner: &[u8]) -> Vec<u8> {
    der_tlv(0x30, inner)
}

fn der_ext(oid_val: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut inner = der_tlv(0x06, oid_val);
    if critical {
        inner.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    inner.extend_from_slice(&der_tlv(0x04, value_der));
    der_seq(&inner)
}

fn der_utc_time(dt: OffsetDateTime) -> Vec<u8> {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    let yy = u8::try_from(utc.year().rem_euclid(100)).unwrap();
    let month = u8::from(utc.month());
    let s = format!(
        "{yy:02}{month:02}{:02}{:02}{:02}{:02}Z",
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    );
    der_tlv(0x17, s.as_bytes())
}

async fn start_mock_acme_server(
    temp_dir: &std::path::Path,
    http_challenge_addr: Option<SocketAddr>,
    tls_alpn_addr: Option<SocketAddr>,
    initial_validity_days: u64,
    provider: Arc<CryptoProvider>,
) -> (
    Arc<MockAcmeState>,
    std::path::PathBuf,
    tokio::task::JoinHandle<()>,
) {
    let now = OffsetDateTime::now_utc();
    let ca_key = neotales_x509::PrivateKey::generate_p256().unwrap();
    let ca_certificate = CertificateBuilder::new(
        DistinguishedName::new().common_name("Mock ACME Root CA"),
        neotales_x509::Validity::new(now - Duration::minutes(5), now + Duration::days(365))
            .unwrap(),
    )
    .ca_with_path_len(Some(0))
    .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN)
    .self_sign(&ca_key)
    .unwrap();

    let ca_pem = ca_certificate.to_pem().unwrap();
    let ca_der = ca_certificate.as_der().to_vec();
    let ca_signing_key = SigningKey::from_pkcs8_der(&ca_key.to_pkcs8_der().unwrap()).unwrap();
    let issuer = neotales_x509::Issuer::new(ca_certificate, ca_key).unwrap();
    let server_private_key = neotales_x509::PrivateKey::generate_p256().unwrap();
    let server_builder = CertificateBuilder::new(
        DistinguishedName::new().common_name("127.0.0.1"),
        neotales_x509::Validity::new(now - Duration::minutes(5), now + Duration::days(30)).unwrap(),
    )
    .san(vec![
        neotales_x509::SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        neotales_x509::SubjectAltName::Dns("localhost".to_owned()),
    ])
    .not_ca();
    let server_certificate = issuer
        .issue(&server_builder, &server_private_key.public_key())
        .unwrap();

    let ca_pem_path = temp_dir.join("mock-acme-ca.crt.pem");
    std::fs::write(&ca_pem_path, &ca_pem).unwrap();

    let server_key = certified_key_from_pem(
        &format!("{}{}", server_certificate.to_pem().unwrap(), ca_pem),
        &server_private_key.to_pkcs8_pem().unwrap(),
        &provider,
    )
    .unwrap();
    let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(server_key)));
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let tls_listener = TlsServeListener::bind("127.0.0.1:0".parse().unwrap(), acceptor)
        .await
        .unwrap();
    let bound_addr = tls_listener.addr;
    let base_url = format!("https://127.0.0.1:{}", bound_addr.port());

    let state = Arc::new(MockAcmeState {
        dns_records: Mutex::new(HashMap::new()),
        dns_presented: Mutex::new(Vec::new()),
        dns_fail: AtomicBool::new(false),
        dns_trigger_fail: AtomicBool::new(false),
        base_url,
        ca_cert_pem: ca_pem,
        ca_cert_der: ca_der,
        ca_signing_key,
        http_challenge_addr,
        tls_alpn_addr,
        provider,
        nonce_seq: AtomicU64::new(1),
        serial_seq: AtomicU64::new(100),
        force_bad_nonce_once: AtomicBool::new(true),
        leaf_validity_days: AtomicU64::new(initial_validity_days),
        nonces: Mutex::new(Vec::new()),
        accounts: Mutex::new(HashMap::new()),
        orders: Mutex::new(HashMap::new()),
        authzs: Mutex::new(HashMap::new()),
        certs: Mutex::new(HashMap::new()),
        last_jwk_thumbprint: Mutex::new(None),
    });

    let router = Router::new()
        .route("/directory", get(handle_directory))
        .route("/new-nonce", head(handle_new_nonce))
        .route("/new-account", post(handle_new_account))
        .route("/new-order", post(handle_new_order))
        .route("/order/{id}", post(handle_order_get))
        .route("/authz/{id}", post(handle_authz))
        .route("/chall/{id}", post(handle_challenge))
        .route("/finalize/{id}", post(handle_finalize))
        .route("/cert/{id}", post(handle_cert_download))
        .route(
            "/zones",
            get(|| async { Json(serde_json::json!({"success":true,"result":[{"id":"zone"}]})) }),
        )
        .route("/zones/zone/dns_records", post(handle_dns_create))
        .route(
            "/zones/zone/dns_records/{id}",
            axum::routing::delete(handle_dns_delete),
        )
        .with_state(Arc::clone(&state));

    let task = tokio::spawn(async move {
        let _ = axum::serve(tls_listener, router).await;
    });

    (state, ca_pem_path, task)
}

async fn handle_dns_create(
    State(state): State<Arc<MockAcmeState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    assert_eq!(headers["authorization"], "Bearer dns-token");
    assert_eq!(body["type"], "TXT");
    let fqdn = body["name"].as_str().unwrap().to_owned();
    let value = body["content"].as_str().unwrap().to_owned();
    let id = state.serial_seq.fetch_add(1, Ordering::SeqCst).to_string();
    state
        .dns_records
        .lock()
        .unwrap()
        .insert(id.clone(), (fqdn.clone(), value.clone()));
    state.dns_presented.lock().unwrap().push((fqdn, value));
    Json(serde_json::json!({"success":true,"result":{"id":id}}))
}

async fn handle_dns_delete(
    State(state): State<Arc<MockAcmeState>>,
    AxumPath(id): AxumPath<String>,
) -> Json<serde_json::Value> {
    assert!(state.dns_records.lock().unwrap().remove(&id).is_some());
    Json(serde_json::json!({"success":true}))
}

#[tokio::test]
async fn acme_dns01_wildcard_apex_persists_hot_swaps_verifies_tls_and_cleans_up() {
    let provider = test_ring_provider();
    let tmp = TempDir::new().unwrap();
    let (state, ca, task) =
        start_mock_acme_server(tmp.path(), None, None, 90, provider.clone()).await;
    let resolver = Arc::new(DynamicCertResolver::new_ring());
    let (addr, tls_task) = spawn_vaelway_tls_server(&resolver, false).await;
    let store: Arc<dyn CertificateStore> =
        Arc::new(FileCertificateStore::open(tmp.path().join("certs")).unwrap());
    let cfg = dns_config(&state, ca);
    let client = Arc::new(
        AcmeClient::new(
            cfg.clone(),
            tmp.path().join("acme"),
            Arc::new(AcmeChallengeRegistry::new()),
            resolver.clone(),
        )
        .unwrap(),
    );
    let manager = AcmeManager::new(cfg, Some(client), store.clone(), resolver, None);
    let cert = manager
        .issue_domains(vec!["*.example.com".into(), "example.com".into()])
        .await
        .unwrap()
        .remove(0);
    assert_eq!(cert.source, vaelway_core::traits::CertSource::AcmeDns01);
    assert!(cert.domains.contains(&"*.example.com".into()));
    assert!(cert.domains.contains(&"example.com".into()));
    let presented = state.dns_presented.lock().unwrap().clone();
    assert_eq!(presented.len(), 2);
    assert_eq!(presented[0].0, "_acme-challenge.example.com");
    assert_eq!(presented[1].0, "_acme-challenge.example.com");
    assert_ne!(presented[0].1, presented[1].1);
    assert!(state.dns_records.lock().unwrap().is_empty());
    assert!(store.get("www.example.com").await.unwrap().is_some());
    verify_https_handshake(
        addr,
        "www.example.com",
        &state.ca_cert_pem,
        provider.clone(),
    )
    .await;
    verify_https_handshake(addr, "example.com", &state.ca_cert_pem, provider).await;
    // DNS-issued certificates participate in forced renewal.
    assert_eq!(manager.renew_all_due(true).await.unwrap().len(), 1);
    assert!(state.dns_records.lock().unwrap().is_empty());
    tls_task.abort();
    task.abort();
}

#[tokio::test]
async fn dns_renewal_issues_separate_apex_and_wildcard_with_tokenless_extension() {
    let provider = test_ring_provider();
    let tmp = TempDir::new().unwrap();
    let (state, ca, task) =
        start_mock_acme_server(tmp.path(), None, None, 90, provider.clone()).await;
    let resolver = Arc::new(DynamicCertResolver::new_ring());
    let (addr, tls_task) = spawn_vaelway_tls_server(&resolver, false).await;
    let store: Arc<dyn CertificateStore> = Arc::new(vaelway_tls::MemoryCertificateStore::new());
    let mut cfg = dns_config(&state, ca);
    cfg.domains = vec!["example.com".into(), "*.example.com".into()];
    let client = Arc::new(
        AcmeClient::new(
            cfg.clone(),
            tmp.path().join("acme"),
            Arc::new(AcmeChallengeRegistry::new()),
            resolver.clone(),
        )
        .unwrap(),
    );
    let manager = AcmeManager::new(cfg, Some(client), store.clone(), resolver, None);
    assert_eq!(manager.renew_all_due(false).await.unwrap().len(), 2);
    assert_eq!(store.list().await.unwrap().len(), 2);
    assert!(state.dns_records.lock().unwrap().is_empty());
    verify_https_handshake(addr, "example.com", &state.ca_cert_pem, provider.clone()).await;
    verify_https_handshake(addr, "www.example.com", &state.ca_cert_pem, provider).await;
    tls_task.abort();
    task.abort();
}

fn dns_config(state: &MockAcmeState, ca: std::path::PathBuf) -> AcmeConfig {
    AcmeConfig {
        enabled:true,agree_tos:true,challenge:AcmeChallengeType::Dns01,
        directory_url:format!("{}/directory",state.base_url),custom_ca_pem:Some(ca),
        dns:Some(serde_json::from_value(serde_json::json!({"provider":"cloudflare","api_token":"dns-token","api_base_url":state.base_url,"propagation_delay":"0ms"})).unwrap()),
        ..Default::default()
    }
}

#[tokio::test]
async fn acme_dns01_cleans_up_on_invalid_authorization_and_trigger_error() {
    let tmp = TempDir::new().unwrap();
    let (state, ca, task) =
        start_mock_acme_server(tmp.path(), None, None, 90, test_ring_provider()).await;
    let cfg = dns_config(&state, ca);
    let client = AcmeClient::new(
        cfg,
        tmp.path().join("acme"),
        Arc::new(AcmeChallengeRegistry::new()),
        Arc::new(DynamicCertResolver::new_ring()),
    )
    .unwrap();
    for trigger_failure in [false, true] {
        state.dns_fail.store(!trigger_failure, Ordering::SeqCst);
        state
            .dns_trigger_fail
            .store(trigger_failure, Ordering::SeqCst);
        assert!(
            client
                .issue_certificate(&["*.example.com".into(), "example.com".into()])
                .await
                .is_err()
        );
        assert!(state.dns_records.lock().unwrap().is_empty());
    }
    assert_eq!(state.dns_presented.lock().unwrap().len(), 2);
    task.abort();
}

#[tokio::test]
async fn acme_dns01_cleans_up_when_issuance_is_cancelled_during_propagation() {
    let tmp = TempDir::new().unwrap();
    let (state, ca, task) =
        start_mock_acme_server(tmp.path(), None, None, 90, test_ring_provider()).await;
    let mut cfg = dns_config(&state, ca);
    cfg.dns.as_mut().unwrap().propagation_delay =
        vaelway_core::types::ConfigDuration::from_secs(60);
    let client = AcmeClient::new(
        cfg,
        tmp.path().join("acme"),
        Arc::new(AcmeChallengeRegistry::new()),
        Arc::new(DynamicCertResolver::new_ring()),
    )
    .unwrap();
    let issuance =
        tokio::spawn(async move { client.issue_certificate(&["example.com".into()]).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while state.dns_presented.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    issuance.abort();
    assert!(issuance.await.unwrap_err().is_cancelled());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !state.dns_records.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    task.abort();
}

#[derive(Debug)]
struct SingleCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

async fn verify_https_handshake(
    addr: SocketAddr,
    sni: &str,
    ca_pem: &str,
    provider: Arc<CryptoProvider>,
) {
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::BufReader::new(ca_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    roots.add_parsable_certificates(certs);

    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let stream = TcpStream::connect(addr)
        .await
        .expect("connect HTTPS server");
    let server_name = ServerName::try_from(sni.to_owned()).expect("valid SNI");
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .expect("TLS client verify issued cert");
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
}

#[allow(deprecated)]
fn test_ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn spawn_http01_challenge_server(
    challenges: Arc<AcmeChallengeRegistry>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new().route(
        "/.well-known/acme-challenge/{token}",
        get({
            move |AxumPath(token): AxumPath<String>| {
                let challenges = Arc::clone(&challenges);
                async move {
                    match challenges.get_http01_key_authorization(&token) {
                        Some(auth) => (StatusCode::OK, auth).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }
        }),
    );
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, task)
}

async fn spawn_vaelway_tls_server(
    resolver: &Arc<DynamicCertResolver>,
    include_acme_alpn: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let tls_cfg = resolver
        .build_server_config(&TlsConfig::default(), include_acme_alpn)
        .unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut req = [0_u8; 64];
                    let _ = tls.read(&mut req).await;
                    let _ = tls.write_all(b"HTTP/1.0 200 OK\r\n\r\nok").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn acme_http01_end_to_end_persists_hot_swaps_and_renews_expiring_cert() {
    let provider = test_ring_provider();
    let tmp = TempDir::new().unwrap();

    let challenges = Arc::new(AcmeChallengeRegistry::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&provider)));
    let store: Arc<dyn CertificateStore> =
        Arc::new(FileCertificateStore::open(tmp.path().join("certs")).unwrap());

    let (challenge_addr, challenge_task) =
        spawn_http01_challenge_server(Arc::clone(&challenges)).await;
    let (tls_addr, tls_task) = spawn_vaelway_tls_server(&resolver, false).await;

    // Start mock ACME server issuing initial certs valid for only 5 days (so renew_before_days=30 triggers renewal!)
    let (mock_state, ca_pem_path, acme_task) = start_mock_acme_server(
        tmp.path(),
        Some(challenge_addr),
        None,
        5,
        Arc::clone(&provider),
    )
    .await;

    let acme_cfg = AcmeConfig {
        enabled: true,
        directory_url: format!("{}/directory", mock_state.base_url),
        email: Some("ops@example.com".to_owned()),
        agree_tos: true,
        challenge: AcmeChallengeType::Http01,
        domains: vec!["service.example.test".to_owned()],
        renew_before_days: 30,
        custom_ca_pem: Some(ca_pem_path),
        ..AcmeConfig::default()
    };

    let client = Arc::new(
        AcmeClient::new(
            acme_cfg.clone(),
            tmp.path().join("acme"),
            Arc::clone(&challenges),
            Arc::clone(&resolver),
        )
        .unwrap(),
    );
    let manager = AcmeManager::new(
        acme_cfg,
        Some(client),
        Arc::clone(&store),
        Arc::clone(&resolver),
        None,
    );

    // 1. Issue certificate (exercises badNonce retry, HTTP-01 callback, CSR signing, persistence, hot-swap)
    let issued = manager
        .issue_domains(vec!["service.example.test".to_owned()])
        .await
        .expect("issue HTTP-01 cert");
    assert_eq!(issued.len(), 1);
    let initial_serial = issued[0].serial_hex.clone();
    assert!(!mock_state.force_bad_nonce_once.load(Ordering::SeqCst));

    // Verify persisted on disk
    let reopened = FileCertificateStore::open(tmp.path().join("certs")).unwrap();
    assert!(
        reopened
            .get("service.example.test")
            .await
            .unwrap()
            .is_some()
    );

    // Verify real tokio-rustls client accepts the hot-swapped cert against the test CA
    verify_https_handshake(
        tls_addr,
        "service.example.test",
        &mock_state.ca_cert_pem,
        Arc::clone(&provider),
    )
    .await;

    // 2. Now mock server issues 90-day certs; initial 5-day cert is within renew_before_days=30 -> renew_all_due(false) renews it!
    mock_state.leaf_validity_days.store(90, Ordering::SeqCst);
    let renewed = manager.renew_all_due(false).await.expect("renew due cert");
    assert_eq!(renewed.len(), 1);
    assert_ne!(renewed[0].serial_hex, initial_serial);

    // Verify renewed cert is active on live HTTPS listener
    verify_https_handshake(
        tls_addr,
        "service.example.test",
        &mock_state.ca_cert_pem,
        Arc::clone(&provider),
    )
    .await;

    // Further non-forced renew_all_due(false) is now a no-op since 90 days > 30 days
    let no_op = manager.renew_all_due(false).await.expect("no-op renew");
    assert_eq!(no_op, Vec::new());

    acme_task.abort();
    challenge_task.abort();
    tls_task.abort();
}

#[tokio::test]
async fn renewal_failure_does_not_starve_other_certs_or_expired_import_issuance() {
    let tmp = TempDir::new().unwrap();
    let provider = test_ring_provider();
    let challenges = Arc::new(AcmeChallengeRegistry::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&provider)));
    let store: Arc<dyn CertificateStore> = Arc::new(vaelway_tls::MemoryCertificateStore::new());
    let (challenge_addr, challenge_task) =
        spawn_http01_challenge_server(Arc::clone(&challenges)).await;
    let (mock, ca_path, acme_task) =
        start_mock_acme_server(tmp.path(), Some(challenge_addr), None, 90, provider).await;
    let cfg = AcmeConfig {
        enabled: true,
        directory_url: format!("{}/directory", mock.base_url),
        agree_tos: true,
        domains: vec!["expired.example.test".into()],
        custom_ca_pem: Some(ca_path),
        ..Default::default()
    };
    for (id, domain, source) in [
        (
            "a-fail",
            "fail.example.test",
            vaelway_core::traits::CertSource::AcmeHttp01,
        ),
        (
            "b-good",
            "good.example.test",
            vaelway_core::traits::CertSource::AcmeHttp01,
        ),
        (
            "c-expired",
            "expired.example.test",
            vaelway_core::traits::CertSource::SelfSigned,
        ),
    ] {
        let mut cert = vaelway_tls::DevCa::generate_self_signed(&[domain.into()], 1).unwrap();
        cert.metadata.id = id.into();
        cert.metadata.source = source;
        cert.metadata.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        store.put(cert).await.unwrap();
    }
    let client = Arc::new(
        AcmeClient::new(
            cfg.clone(),
            tmp.path().join("acme"),
            challenges,
            Arc::clone(&resolver),
        )
        .unwrap(),
    );
    let manager = AcmeManager::new(cfg, Some(client), Arc::clone(&store), resolver, None);
    let renewed = manager.renew_all_due(false).await.unwrap();
    assert_eq!(renewed.len(), 2);
    for domain in ["good.example.test", "expired.example.test"] {
        assert!(
            renewed
                .iter()
                .any(|cert| cert.domains.contains(&domain.to_owned())
                    && cert.not_after > time::OffsetDateTime::now_utc())
        );
    }
    assert!(store.get("a-fail").await.unwrap().is_some());
    acme_task.abort();
    challenge_task.abort();
}

#[tokio::test]
async fn acme_tls_alpn01_end_to_end_issues_and_verifies() {
    let provider = test_ring_provider();
    let tmp = TempDir::new().unwrap();

    let challenges = Arc::new(AcmeChallengeRegistry::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&provider)));
    let store: Arc<dyn CertificateStore> =
        Arc::new(FileCertificateStore::open(tmp.path().join("certs")).unwrap());

    // Live Vaelway TLS listener with `acme-tls/1` ALPN enabled
    let https_cfg = resolver
        .build_server_config(&TlsConfig::default(), true)
        .unwrap();
    let https_acceptor = TlsAcceptor::from(https_cfg);
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_listener.local_addr().unwrap();
    let https_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = https_listener.accept().await else {
                break;
            };
            let acceptor = https_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut req = [0_u8; 64];
                    let _ = tls.read(&mut req).await;
                    let _ = tls.write_all(b"HTTP/1.0 200 OK\r\n\r\nok").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let (mock_state, ca_pem_path, acme_task) = start_mock_acme_server(
        tmp.path(),
        None,
        Some(https_addr),
        60,
        Arc::clone(&provider),
    )
    .await;

    let acme_cfg = AcmeConfig {
        enabled: true,
        directory_url: format!("{}/directory", mock_state.base_url),
        email: Some("ops@example.com".to_owned()),
        agree_tos: true,
        challenge: AcmeChallengeType::TlsAlpn01,
        domains: vec!["alpn.example.test".to_owned()],
        renew_before_days: 30,
        custom_ca_pem: Some(ca_pem_path),
        ..AcmeConfig::default()
    };

    let client = Arc::new(
        AcmeClient::new(
            acme_cfg.clone(),
            tmp.path().join("acme"),
            Arc::clone(&challenges),
            Arc::clone(&resolver),
        )
        .unwrap(),
    );
    let manager = AcmeManager::new(
        acme_cfg,
        Some(client),
        Arc::clone(&store),
        Arc::clone(&resolver),
        None,
    );

    let issued = manager
        .issue_domains(vec!["alpn.example.test".to_owned()])
        .await
        .expect("issue TLS-ALPN-01 cert");
    assert_eq!(issued.len(), 1);

    verify_https_handshake(
        https_addr,
        "alpn.example.test",
        &mock_state.ca_cert_pem,
        Arc::clone(&provider),
    )
    .await;

    acme_task.abort();
    https_task.abort();
}
