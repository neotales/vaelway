//! Local, single-order RFC 8555 test CA and wire-level MySQL backend.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use neotales_x509::{CertificateBuilder, DistinguishedName, KeyUsage, pem};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{Duration as Days, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use x509_parser::prelude::FromDer as _;

pub(crate) async fn until<F, Fut>(mut predicate: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(8), async {
        while !predicate().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition converges");
}

pub(crate) async fn write_packet<S: AsyncWrite + Unpin>(
    stream: &mut S,
    sequence: u8,
    payload: &[u8],
) {
    let length = u32::try_from(payload.len()).unwrap().to_le_bytes();
    stream
        .write_all(&[length[0], length[1], length[2], sequence])
        .await
        .unwrap();
    stream.write_all(payload).await.unwrap();
}

pub(crate) async fn read_packet<S: AsyncRead + Unpin>(stream: &mut S) -> (u8, Vec<u8>) {
    let mut header = [0; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]);
    let mut body = vec![0; usize::try_from(length).unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    (header[3], body)
}

pub(crate) async fn mysql_backend() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = b"\x0a8.0-mock\0".to_vec();
        greeting.extend(1_u32.to_le_bytes());
        greeting.extend(b"12345678\0");
        greeting.extend(0_u16.to_le_bytes());
        greeting.extend([33, 2, 0, 0, 0, 21]);
        greeting.extend([0; 10]);
        greeting.extend(b"abcdefghijkl\0mysql_native_password\0");
        write_packet(&mut stream, 0, &greeting).await;
        let (sequence, request) = read_packet(&mut stream).await;
        assert_eq!(sequence, 1, "STARTTLS sequence is reconciled upstream");
        assert_eq!(
            request[1] & 8,
            0,
            "CLIENT_SSL cleared toward plaintext upstream"
        );
        write_packet(&mut stream, 2, b"\x00\x00\x00\x02\x00\x00\x00").await;
        assert_eq!(
            read_packet(&mut stream).await,
            (0, b"\x03SELECT 1".to_vec())
        );
        write_packet(&mut stream, 1, b"result").await;
    });
    (address, task)
}

struct Authority {
    base: String,
    ca_pem: String,
    ca_der: Vec<u8>,
    key: SigningKey,
    challenge: Mutex<Option<SocketAddr>>,
    account: Mutex<Option<(VerifyingKey, String)>>,
    nonces: Mutex<BTreeSet<String>>,
    sequence: AtomicU64,
    validated: AtomicBool,
    certificate: Mutex<Option<String>>,
}

pub(crate) struct MockAcme {
    pub base: String,
    state: Arc<Authority>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockAcme {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockAcme {
    pub(crate) async fn start() -> Self {
        let now = OffsetDateTime::now_utc();
        let key = neotales_x509::PrivateKey::generate_p256().unwrap();
        let certificate = CertificateBuilder::new(
            DistinguishedName::new().common_name("WU9 mock ACME CA"),
            neotales_x509::Validity::new(now - Days::minutes(5), now + Days::days(365)).unwrap(),
        )
        .ca_with_path_len(Some(0))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN | KeyUsage::DIGITAL_SIGNATURE)
        .self_sign(&key)
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Authority {
            base: base.clone(),
            ca_pem: certificate.to_pem().unwrap(),
            ca_der: certificate.into_der(),
            key: SigningKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()).unwrap(),
            challenge: Mutex::new(None),
            account: Mutex::new(None),
            nonces: Mutex::new(BTreeSet::new()),
            sequence: AtomicU64::new(1),
            validated: AtomicBool::new(false),
            certificate: Mutex::new(None),
        });
        let router = Router::new()
            .route("/directory", get(directory))
            .route("/nonce", head(nonce))
            .route("/{*path}", post(acme))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self { base, state, task }
    }

    pub(crate) fn set_challenge(&self, address: SocketAddr) {
        *self.state.challenge.lock().unwrap() = Some(address);
    }

    pub(crate) fn validated(&self) -> bool {
        self.state.validated.load(Ordering::SeqCst)
    }

    pub(crate) fn root_der(&self) -> &[u8] {
        &self.state.ca_der
    }
}

impl Authority {
    fn headers(&self) -> HeaderMap {
        let nonce = format!("nonce-{}", self.sequence.fetch_add(1, Ordering::SeqCst));
        self.nonces.lock().unwrap().insert(nonce.clone());
        let mut headers = HeaderMap::new();
        headers.insert("replay-nonce", HeaderValue::from_str(&nonce).unwrap());
        headers
    }

    fn order(&self) -> Value {
        let status = if self.certificate.lock().unwrap().is_some() {
            "valid"
        } else if self.validated.load(Ordering::SeqCst) {
            "ready"
        } else {
            "pending"
        };
        json!({
            "status": status, "identifiers": [{"type":"dns","value":"localhost"}],
            "authorizations": [format!("{}/authz", self.base)],
            "finalize": format!("{}/finalize", self.base),
            "certificate": (status == "valid").then(|| format!("{}/certificate", self.base))
        })
    }

    fn decode(&self, path: &str, body: &[u8]) -> Value {
        let envelope: Value = serde_json::from_slice(body).unwrap();
        let protected = envelope["protected"].as_str().unwrap();
        let payload = envelope["payload"].as_str().unwrap();
        let header: Value = serde_json::from_slice(&B64.decode(protected).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["url"], format!("{}{path}", self.base));
        assert!(
            self.nonces
                .lock()
                .unwrap()
                .remove(header["nonce"].as_str().unwrap()),
            "fresh nonce"
        );
        let key = if path == "/account" {
            let jwk = &header["jwk"];
            assert_eq!(jwk["crv"], "P-256");
            assert_eq!(jwk["kty"], "EC");
            let x = jwk["x"].as_str().unwrap();
            let y = jwk["y"].as_str().unwrap();
            let mut point = vec![4];
            point.extend(B64.decode(x).unwrap());
            point.extend(B64.decode(y).unwrap());
            let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
            let thumbprint = B64.encode(Sha256::digest(
                format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#).as_bytes(),
            ));
            *self.account.lock().unwrap() = Some((key, thumbprint));
            key
        } else {
            assert_eq!(header["kid"], format!("{}/account/1", self.base));
            self.account.lock().unwrap().as_ref().unwrap().0
        };
        let signature =
            Signature::from_slice(&B64.decode(envelope["signature"].as_str().unwrap()).unwrap())
                .unwrap();
        key.verify(format!("{protected}.{payload}").as_bytes(), &signature)
            .expect("valid ES256 JWS signature");
        if payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap()
        }
    }
}

async fn directory(State(state): State<Arc<Authority>>) -> impl IntoResponse {
    (
        state.headers(),
        Json(json!({
            "newNonce": format!("{}/nonce", state.base),
            "newAccount": format!("{}/account", state.base),
            "newOrder": format!("{}/new-order", state.base)
        })),
    )
}

async fn nonce(State(state): State<Arc<Authority>>) -> impl IntoResponse {
    (StatusCode::NO_CONTENT, state.headers())
}

async fn acme(
    State(state): State<Arc<Authority>>,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let path = uri.path();
    let payload = state.decode(path, &body);
    let mut headers = state.headers();
    let response = match path {
        "/account" => {
            headers.insert(
                "location",
                HeaderValue::from_str(&format!("{}/account/1", state.base)).unwrap(),
            );
            (StatusCode::CREATED, json!({"status":"valid"}))
        }
        "/new-order" => {
            state.validated.store(false, Ordering::SeqCst);
            *state.certificate.lock().unwrap() = None;
            assert_eq!(
                payload["identifiers"],
                json!([{"type":"dns","value":"localhost"}])
            );
            headers.insert(
                "location",
                HeaderValue::from_str(&format!("{}/order", state.base)).unwrap(),
            );
            (StatusCode::CREATED, state.order())
        }
        "/authz" => (
            StatusCode::OK,
            json!({
                "identifier": {"type":"dns","value":"localhost"},
                "status": if state.validated.load(Ordering::SeqCst) { "valid" } else { "pending" },
                "challenges": [{"type":"http-01", "url":format!("{}/challenge", state.base), "token":"wu9-token", "status":"pending"}]
            }),
        ),
        "/challenge" => {
            let address = state.challenge.lock().unwrap().unwrap();
            let expected = format!(
                "wu9-token.{}",
                state.account.lock().unwrap().as_ref().unwrap().1
            );
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap();
            let response = client
                .get(format!(
                    "http://{address}/.well-known/acme-challenge/wu9-token"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.text().await.unwrap(), expected);
            state.validated.store(true, Ordering::SeqCst);
            (StatusCode::OK, json!({"status":"valid"}))
        }
        "/order" => (StatusCode::OK, state.order()),
        "/finalize" => {
            assert!(state.validated.load(Ordering::SeqCst));
            let csr = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
            let chain = format!(
                "{}{}",
                sign_csr(&csr, &state.ca_der, &state.key),
                state.ca_pem
            );
            *state.certificate.lock().unwrap() = Some(chain);
            (StatusCode::OK, state.order())
        }
        "/certificate" => {
            headers.insert(
                "content-type",
                HeaderValue::from_static("application/pem-certificate-chain"),
            );
            return (headers, state.certificate.lock().unwrap().clone().unwrap()).into_response();
        }
        _ => panic!("unexpected ACME path {path}"),
    };
    (response.0, headers, Json(response.1)).into_response()
}

// Small DER encoder for issuing the *CSR's* public key, not an unrelated mock leaf.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(u8::try_from(value.len()).unwrap());
    } else {
        let bytes = value.len().to_be_bytes();
        let bytes = &bytes[bytes.iter().position(|byte| *byte != 0).unwrap()..];
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend(bytes);
    }
    out.extend(value);
    out
}

fn sequence(value: &[u8]) -> Vec<u8> {
    tlv(0x30, value)
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut content = tlv(6, oid);
    if critical {
        content.extend([1, 1, 0xff]);
    }
    content.extend(tlv(4, value));
    sequence(&content)
}

fn utc(time: OffsetDateTime) -> Vec<u8> {
    tlv(
        0x17,
        format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            time.year().rem_euclid(100),
            u8::from(time.month()),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        )
        .as_bytes(),
    )
}

fn sign_csr(der: &[u8], ca: &[u8], key: &SigningKey) -> String {
    let (_, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(der).unwrap();
    let (_, ca) = x509_parser::parse_x509_certificate(ca).unwrap();
    let san = csr
        .certification_request_info
        .iter_attributes()
        .find_map(|attribute| {
            if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(request) =
                attribute.parsed_attribute()
            {
                request
                    .extensions
                    .iter()
                    .find(|extension| extension.oid.to_id_string() == "2.5.29.17")
                    .map(|extension| extension.value.to_vec())
            } else {
                None
            }
        })
        .unwrap();
    let algorithm = sequence(&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]);
    let now = OffsetDateTime::now_utc();
    let mut validity = utc(now - Days::minutes(5));
    validity.extend(utc(now + Days::days(90)));
    let mut extensions = extension(&[0x55, 0x1d, 0x13], true, &[0x30, 0]);
    extensions.extend(extension(&[0x55, 0x1d, 0x0f], true, &[3, 2, 5, 0xa0]));
    extensions.extend(extension(
        &[0x55, 0x1d, 0x25],
        false,
        &sequence(&[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1]),
    ));
    extensions.extend(extension(&[0x55, 0x1d, 0x11], false, &san));
    let mut tbs = vec![0xa0, 3, 2, 1, 2, 2, 1, 1];
    tbs.extend(&algorithm);
    tbs.extend(ca.subject().as_raw());
    tbs.extend(sequence(&validity));
    tbs.extend(csr.certification_request_info.subject.as_raw());
    tbs.extend(csr.certification_request_info.subject_pki.raw);
    tbs.extend(tlv(0xa3, &sequence(&extensions)));
    let tbs = sequence(&tbs);
    let signature: DerSignature = key.sign(&tbs);
    let mut bits = vec![0];
    bits.extend(signature.to_bytes());
    let mut cert = tbs;
    cert.extend(algorithm);
    cert.extend(tlv(3, &bits));
    pem::encode("CERTIFICATE", &sequence(&cert)).unwrap()
}
