//! Pure-Rust RFC 8555 ACME client, HTTP-01 / TLS-ALPN-01 / DNS-01 challenges, and renewal.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use neotales_age::AgeFile;
use neotales_x509::{
    CertificateBuilder, DistinguishedName, PrivateKey, RequestBuilder, Validity, pem,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use vaelway_core::config::{AcmeChallengeType, AcmeConfig, UpstreamTlsConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{
    AcmeAdminController, AcmeChallengeHandler, CertMetadata, CertSource, CertificateStore,
    StoredCertificate,
};
use zeroize::Zeroizing;

use crate::dev_ca::{DevCa, build_sans};
use crate::dns::{
    Dns01PresentHandle, Dns01Provider, Dns01Record, build_dns01_provider_with_custom_ca,
    dns01_fqdn, dns01_txt_value,
};
use crate::resolver::{DynamicCertResolver, build_upstream_tls_config_with_provider};
use crate::store::{
    AgeEncryptionConfig, cert_matches_domain, parse_cert_metadata, write_atomic_file,
};

/// RFC 8737 `id-pe-acmeIdentifier` X.509 extension OID.
pub const OID_ACME_IDENTIFIER: &str = "1.3.6.1.5.5.7.1.31";

const MAX_BAD_NONCE_RETRIES: usize = 3;
const DEFAULT_POLL_TIMEOUT: StdDuration = StdDuration::from_secs(60);

/// Thread-safe registry for active ACME HTTP-01 challenge responses.
///
/// Implements [`vaelway_core::traits::AcmeChallengeHandler`] so `vaelway-proxy` can answer
/// `GET /.well-known/acme-challenge/{token}` directly without depending on `vaelway-tls` internals.
#[derive(Debug, Default)]
pub struct AcmeChallengeRegistry {
    http01: RwLock<HashMap<String, String>>,
}

impl AcmeChallengeRegistry {
    /// Creates an empty ACME challenge registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active HTTP-01 `(token, key_authorization)` pair and returns an RAII guard
    /// that removes `token` automatically when dropped.
    pub fn register_http01(
        self: &Arc<Self>,
        token: impl Into<String>,
        key_authorization: impl Into<String>,
    ) -> Http01ChallengeGuard {
        let token = token.into();
        let key_authorization = key_authorization.into();
        if let Ok(mut guard) = self.http01.write() {
            guard.insert(token.clone(), key_authorization);
        }
        Http01ChallengeGuard {
            registry: Arc::clone(self),
            token,
        }
    }

    /// Removes a token explicitly (normally handled by [`Http01ChallengeGuard`]).
    pub fn remove_http01(&self, token: &str) {
        if let Ok(mut guard) = self.http01.write() {
            guard.remove(token);
        }
    }
}

impl AcmeChallengeHandler for AcmeChallengeRegistry {
    fn get_http01_key_authorization(&self, token: &str) -> Option<String> {
        self.http01
            .read()
            .ok()
            .and_then(|guard| guard.get(token).cloned())
    }
}

/// RAII cleanup guard for an active HTTP-01 challenge token.
#[derive(Debug)]
pub struct Http01ChallengeGuard {
    registry: Arc<AcmeChallengeRegistry>,
    token: String,
}

impl Drop for Http01ChallengeGuard {
    fn drop(&mut self) {
        self.registry.remove_http01(&self.token);
    }
}

/// RAII cleanup guard for an active TLS-ALPN-01 (`acme-tls/1`) challenge certificate.
#[derive(Debug)]
pub struct TlsAlpn01ChallengeGuard {
    resolver: Arc<DynamicCertResolver>,
    domain: String,
}

struct DnsCleanupGuard {
    provider: Arc<dyn Dns01Provider>,
    handle: Option<Dns01PresentHandle>,
}

impl DnsCleanupGuard {
    async fn cleanup(&mut self) -> Result<(), VaelwayError> {
        if let Some(handle) = &self.handle {
            self.provider.cleanup(handle).await?;
            self.handle = None;
        }
        Ok(())
    }
}

impl Drop for DnsCleanupGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let provider = self.provider.clone();
            tokio::spawn(async move {
                if let Err(error) = provider.cleanup(&handle).await {
                    tracing::error!(%error, "DNS-01 cancellation cleanup failed");
                }
            });
        }
    }
}

impl Drop for TlsAlpn01ChallengeGuard {
    fn drop(&mut self) {
        self.resolver.remove_alpn_challenge(&self.domain);
    }
}

#[derive(Debug, Default)]
struct NoncePool {
    nonces: Mutex<Vec<String>>,
}

impl NoncePool {
    fn capture(&self, headers: &reqwest::header::HeaderMap) {
        if let Some(value) = headers.get("replay-nonce").and_then(|v| v.to_str().ok())
            && !value.is_empty()
            && let Ok(mut guard) = self.nonces.try_lock()
        {
            guard.push(value.to_owned());
        }
    }

    async fn capture_async(&self, headers: &reqwest::header::HeaderMap) {
        if let Some(value) = headers.get("replay-nonce").and_then(|v| v.to_str().ok())
            && !value.is_empty()
        {
            self.nonces.lock().await.push(value.to_owned());
        }
    }

    async fn pop_or_fetch(
        &self,
        http: &reqwest::Client,
        new_nonce_url: &str,
    ) -> Result<String, VaelwayError> {
        if let Some(nonce) = self.nonces.lock().await.pop() {
            return Ok(nonce);
        }

        let resp = http
            .head(new_nonce_url)
            .send()
            .await
            .map_err(|err| VaelwayError::Acme(format!("ACME HEAD newNonce failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(VaelwayError::Acme(format!(
                "ACME HEAD newNonce returned HTTP {}",
                resp.status()
            )));
        }
        let nonce = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                VaelwayError::Acme("ACME newNonce response missing Replay-Nonce header".to_owned())
            })?;
        Ok(nonce)
    }
}

/// ACME directory document (RFC 8555 §7.1.1).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeDirectory {
    /// Endpoint for fetching fresh replay nonces (`HEAD`).
    pub new_nonce: String,
    /// Endpoint for registering or looking up an ACME account.
    pub new_account: String,
    /// Endpoint for submitting a new certificate order.
    pub new_order: String,
    /// Optional endpoint for revoking a certificate.
    pub revoke_cert: Option<String>,
    /// Optional endpoint for account key rollover.
    pub key_change: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AcmeProblem {
    #[serde(rename = "type")]
    problem_type: Option<String>,
    detail: Option<String>,
    status: Option<u16>,
}

#[derive(Debug, Serialize)]
struct AcmeIdentifier {
    #[serde(rename = "type")]
    id_type: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct OrderResponse {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthorizationResponse {
    identifier: AuthzIdentifier,
    status: String,
    #[serde(default)]
    challenges: Vec<ChallengeObject>,
}

#[derive(Debug, Deserialize)]
struct AuthzIdentifier {
    #[serde(rename = "type")]
    id_type: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ChallengeObject {
    #[serde(rename = "type")]
    challenge_type: String,
    url: String,
    #[serde(default)]
    token: Option<String>,
    error: Option<serde_json::Value>,
}

impl ChallengeObject {
    fn required_token(&self, domain: &str) -> Result<&str, VaelwayError> {
        self.token.as_deref().ok_or_else(|| {
            VaelwayError::Acme(format!(
                "ACME '{}' challenge for '{domain}' is missing a token",
                self.challenge_type
            ))
        })
    }
}

/// Pure-Rust RFC 8555 ACME client supporting ES256 JWS, HTTP-01, TLS-ALPN-01, and DNS-01.
pub struct AcmeClient {
    dns: Option<Arc<dyn Dns01Provider>>,
    config: AcmeConfig,
    http: reqwest::Client,
    signing_key: SigningKey,
    jwk: serde_json::Value,
    thumbprint: String,
    nonce_pool: NoncePool,
    directory: Mutex<Option<AcmeDirectory>>,
    account_url: Mutex<Option<String>>,
    challenges: Arc<AcmeChallengeRegistry>,
    resolver: Arc<DynamicCertResolver>,
}

impl fmt::Debug for AcmeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeClient")
            .field("directory_url", &self.config.directory_url)
            .field("challenge", &self.config.challenge)
            .field("thumbprint", &self.thumbprint)
            .field("signing_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl AcmeClient {
    /// Creates an [`AcmeClient`] storing/loading its P-256 account key under `account_dir`.
    pub fn new(
        config: AcmeConfig,
        account_dir: impl AsRef<Path>,
        challenges: Arc<AcmeChallengeRegistry>,
        resolver: Arc<DynamicCertResolver>,
    ) -> Result<Self, VaelwayError> {
        Self::new_with_age(config, account_dir, None, challenges, resolver)
    }

    /// Creates an [`AcmeClient`] with optional `neotales-age` encryption for the persisted account key.
    pub fn new_with_age(
        config: AcmeConfig,
        account_dir: impl AsRef<Path>,
        age: Option<&AgeEncryptionConfig>,
        challenges: Arc<AcmeChallengeRegistry>,
        resolver: Arc<DynamicCertResolver>,
    ) -> Result<Self, VaelwayError> {
        let upstream_tls = UpstreamTlsConfig {
            enabled: true,
            ca_pem: config.custom_ca_pem.clone(),
            ..UpstreamTlsConfig::default()
        };
        let tls_cfg = build_upstream_tls_config_with_provider(
            &upstream_tls,
            Arc::clone(resolver.provider()),
        )?;

        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls_cfg).clone())
            // Provider POST bodies can contain credentials; never replay them to redirects.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(StdDuration::from_secs(30))
            .build()
            .map_err(|err| {
                VaelwayError::Acme(format!("failed to build ACME HTTP client: {err}"))
            })?;

        let signing_key = load_or_create_account_key(account_dir.as_ref(), age)?;
        let (jwk, thumbprint) = compute_jwk_and_thumbprint(&signing_key);
        let dns = if config.challenge == AcmeChallengeType::Dns01 {
            Some(build_dns01_provider_with_custom_ca(
                config
                    .dns
                    .as_ref()
                    .ok_or_else(|| VaelwayError::Acme("DNS-01 requires acme.dns".into()))?,
                http.clone(),
                config.custom_ca_pem.clone(),
            )?)
        } else {
            None
        };

        Ok(Self {
            config,
            http,
            signing_key,
            jwk,
            thumbprint,
            nonce_pool: NoncePool::default(),
            directory: Mutex::new(None),
            account_url: Mutex::new(None),
            challenges,
            resolver,
            dns,
        })
    }

    /// Returns this account's RFC 7638 base64url-encoded SHA-256 JWK thumbprint.
    pub fn account_thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Fetches (and caches) the ACME server's directory resource.
    pub async fn directory(&self) -> Result<AcmeDirectory, VaelwayError> {
        if let Some(dir) = self.directory.lock().await.clone() {
            return Ok(dir);
        }
        let resp = self
            .http
            .get(&self.config.directory_url)
            .send()
            .await
            .map_err(|err| VaelwayError::Acme(format!("ACME GET directory failed: {err}")))?;
        self.nonce_pool.capture(resp.headers());
        if !resp.status().is_success() {
            return Err(VaelwayError::Acme(format!(
                "ACME directory returned HTTP {}",
                resp.status()
            )));
        }
        let dir: AcmeDirectory = resp
            .json()
            .await
            .map_err(|err| VaelwayError::Acme(format!("invalid ACME directory JSON: {err}")))?;
        *self.directory.lock().await = Some(dir.clone());
        Ok(dir)
    }

    /// Registers or retrieves the ACME account URL (`kid`).
    pub async fn ensure_account(&self) -> Result<String, VaelwayError> {
        if let Some(url) = self.account_url.lock().await.clone() {
            return Ok(url);
        }
        if !self.config.agree_tos {
            return Err(VaelwayError::Acme(
                "ACME terms of service must be accepted (acme.agree_tos = true)".to_owned(),
            ));
        }
        let dir = self.directory().await?;

        let mut payload = serde_json::Map::new();
        payload.insert(
            "termsOfServiceAgreed".to_owned(),
            serde_json::Value::Bool(true),
        );
        if let Some(ref email) = self.config.email {
            let contact = if email.starts_with("mailto:") {
                email.clone()
            } else {
                format!("mailto:{email}")
            };
            payload.insert(
                "contact".to_owned(),
                serde_json::Value::Array(vec![serde_json::Value::String(contact)]),
            );
        }

        if let (Some(kid), Some(hmac_key)) = (&self.config.eab_kid, &self.config.eab_hmac_key) {
            let eab = build_eab_jws(kid, hmac_key.expose(), &dir.new_account, &self.jwk)?;
            payload.insert("externalAccountBinding".to_owned(), eab);
        }

        let resp = self
            .signed_post_raw(
                &dir.new_account,
                Some(&serde_json::Value::Object(payload)),
                true,
                None,
            )
            .await?;

        let location = resp
            .headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                VaelwayError::Acme("ACME newAccount response missing Location header".to_owned())
            })?;

        *self.account_url.lock().await = Some(location.clone());
        Ok(location)
    }

    /// Executes a complete RFC 8555 certificate issuance flow for `domains`.
    pub async fn issue_certificate(
        &self,
        domains: &[String],
    ) -> Result<StoredCertificate, VaelwayError> {
        if domains.is_empty() {
            return Err(VaelwayError::Acme(
                "at least one domain is required for ACME issuance".to_owned(),
            ));
        }

        let dir = self.directory().await?;
        let kid = self.ensure_account().await?;

        let identifiers: Vec<AcmeIdentifier> = domains
            .iter()
            .map(|d| {
                let id_type = if d.parse::<IpAddr>().is_ok() {
                    "ip".to_owned()
                } else {
                    "dns".to_owned()
                };
                AcmeIdentifier {
                    id_type,
                    value: d.clone(),
                }
            })
            .collect();

        let order_req = serde_json::json!({ "identifiers": identifiers });
        let order_resp_raw = self
            .signed_post_raw(&dir.new_order, Some(&order_req), false, Some(&kid))
            .await?;
        let order_url = order_resp_raw
            .headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let mut order: OrderResponse = serde_json::from_slice(&order_resp_raw.body)
            .map_err(|err| VaelwayError::Acme(format!("invalid ACME order JSON: {err}")))?;

        for authz_url in &order.authorizations {
            self.solve_authorization(authz_url, &kid).await?;
        }

        if let Some(ref url) = order_url
            && order.status != "ready"
            && order.status != "valid"
        {
            order = self
                .poll_order(url, &kid, |o| o.status == "ready" || o.status == "valid")
                .await?;
        }

        if order.status == "invalid" {
            return Err(VaelwayError::Acme(
                "ACME order transitioned to invalid before finalize".to_owned(),
            ));
        }

        let (leaf_key_pem, csr_der) = build_leaf_key_and_csr(domains)?;
        if order.status != "valid" {
            let finalize_payload = serde_json::json!({
                "csr": URL_SAFE_NO_PAD.encode(&csr_der),
            });
            let fin_raw = self
                .signed_post_raw(&order.finalize, Some(&finalize_payload), false, Some(&kid))
                .await?;
            order = serde_json::from_slice(&fin_raw.body)
                .map_err(|err| VaelwayError::Acme(format!("invalid finalize order JSON: {err}")))?;
        }

        if order.status != "valid" || order.certificate.is_none() {
            let poll_target = order_url.as_deref().ok_or_else(|| {
                VaelwayError::Acme("ACME order missing Location URL for polling".to_owned())
            })?;
            order = self
                .poll_order(poll_target, &kid, |o| {
                    o.status == "valid" && o.certificate.is_some()
                })
                .await?;
        }

        let cert_url = order.certificate.ok_or_else(|| {
            VaelwayError::Acme("ACME valid order missing certificate URL".to_owned())
        })?;

        let cert_resp = self
            .signed_post_with_accept(
                &cert_url,
                None,
                false,
                Some(&kid),
                Some("application/pem-certificate-chain"),
            )
            .await?;

        let cert_chain_pem = String::from_utf8(cert_resp.body).map_err(|err| {
            VaelwayError::Acme(format!("ACME certificate chain is not UTF-8 PEM: {err}"))
        })?;

        let source = match self.config.challenge {
            AcmeChallengeType::Http01 => CertSource::AcmeHttp01,
            AcmeChallengeType::TlsAlpn01 => CertSource::AcmeTlsAlpn01,
            AcmeChallengeType::Dns01 => CertSource::AcmeDns01,
        };
        let primary_id = domains[0].clone();
        let metadata = parse_cert_metadata(primary_id, &cert_chain_pem, source, false)?;

        Ok(StoredCertificate {
            metadata,
            cert_chain_pem,
            private_key_pem: leaf_key_pem,
        })
    }

    async fn solve_authorization(&self, authz_url: &str, kid: &str) -> Result<(), VaelwayError> {
        let raw = self
            .signed_post_raw(authz_url, None, false, Some(kid))
            .await?;
        let authz: AuthorizationResponse = serde_json::from_slice(&raw.body)
            .map_err(|err| VaelwayError::Acme(format!("invalid ACME authorization JSON: {err}")))?;

        if authz.status == "valid" {
            return Ok(());
        }

        let expected_type = match self.config.challenge {
            AcmeChallengeType::Http01 => "http-01",
            AcmeChallengeType::TlsAlpn01 => "tls-alpn-01",
            AcmeChallengeType::Dns01 => "dns-01",
        };

        let chall = authz
            .challenges
            .iter()
            .find(|c| c.challenge_type == expected_type)
            .ok_or_else(|| {
                VaelwayError::Acme(format!(
                    "ACME authorization for '{}' does not offer '{expected_type}' challenge",
                    authz.identifier.value
                ))
            })?;

        let token = chall.required_token(&authz.identifier.value)?;
        let key_auth = format!("{}.{}", token, self.thumbprint);
        if self.config.challenge == AcmeChallengeType::Dns01 {
            let provider = self
                .dns
                .clone()
                .ok_or_else(|| VaelwayError::Acme("DNS provider missing".into()))?;
            let dns = self
                .config
                .dns
                .as_ref()
                .ok_or_else(|| VaelwayError::Acme("DNS configuration missing".into()))?;
            let record = Dns01Record {
                fqdn: dns01_fqdn(&authz.identifier.value),
                domain: authz
                    .identifier
                    .value
                    .trim_start_matches("*.")
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
                value: dns01_txt_value(&key_auth),
                ttl: dns.ttl,
            };
            // Let present finish even if runtime reload cancels issuance. The returned guard
            // cleans up when the detached task's unclaimed result is dropped.
            let mut guard = tokio::spawn(async move {
                let handle = provider.present(&record).await?;
                Ok::<_, VaelwayError>(DnsCleanupGuard {
                    provider,
                    handle: Some(handle),
                })
            })
            .await
            .map_err(|_| VaelwayError::Acme("DNS presentation task failed".into()))??;
            let result = async {
                tokio::time::sleep(dns.propagation_delay.as_duration()).await;
                self.validate_challenge(authz_url, kid, chall, &authz.identifier.value)
                    .await
            }
            .await;
            let cleanup = guard.cleanup().await;
            return match (result, cleanup) {
                (Err(issue), Err(cleanup)) => Err(VaelwayError::Acme(format!(
                    "{issue}; DNS cleanup also failed: {cleanup}"
                ))),
                (Err(issue), _) => Err(issue),
                (Ok(()), cleanup) => cleanup,
            };
        }

        let _http_guard: Option<Http01ChallengeGuard>;
        let _alpn_guard: Option<TlsAlpn01ChallengeGuard>;

        match self.config.challenge {
            AcmeChallengeType::Http01 => {
                _alpn_guard = None;
                _http_guard = Some(self.challenges.register_http01(token, &key_auth));
            }
            AcmeChallengeType::TlsAlpn01 => {
                _http_guard = None;
                let (cert_pem, key_pem) = build_tls_alpn01_cert(
                    &authz.identifier.id_type,
                    &authz.identifier.value,
                    &key_auth,
                )?;
                self.resolver.upsert_alpn_challenge(
                    &authz.identifier.value,
                    &cert_pem,
                    &key_pem,
                )?;
                _alpn_guard = Some(TlsAlpn01ChallengeGuard {
                    resolver: Arc::clone(&self.resolver),
                    domain: authz.identifier.value.clone(),
                });
            }
            AcmeChallengeType::Dns01 => unreachable!("DNS-01 handled above"),
        }

        self.validate_challenge(authz_url, kid, chall, &authz.identifier.value)
            .await
    }

    async fn validate_challenge(
        &self,
        authz_url: &str,
        kid: &str,
        chall: &ChallengeObject,
        domain: &str,
    ) -> Result<(), VaelwayError> {
        let _trigger = self
            .signed_post_raw(&chall.url, Some(&serde_json::json!({})), false, Some(kid))
            .await?;

        let deadline = tokio::time::Instant::now() + DEFAULT_POLL_TIMEOUT;
        let mut backoff = StdDuration::from_millis(25);
        loop {
            let poll_raw = self
                .signed_post_raw(authz_url, None, false, Some(kid))
                .await?;
            let polled: AuthorizationResponse =
                serde_json::from_slice(&poll_raw.body).map_err(|err| {
                    VaelwayError::Acme(format!("invalid ACME authorization poll JSON: {err}"))
                })?;

            match polled.status.as_str() {
                "valid" => return Ok(()),
                "invalid" | "revoked" | "expired" | "deactivated" => {
                    let detail = polled
                        .challenges
                        .iter()
                        .find_map(|c| c.error.as_ref())
                        .map_or_else(|| polled.status.clone(), ToString::to_string);
                    return Err(VaelwayError::Acme(format!(
                        "ACME authorization failed for '{domain}': {detail}"
                    )));
                }
                _ => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(VaelwayError::Acme(format!(
                            "timed out waiting for ACME authorization '{domain}'"
                        )));
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(StdDuration::from_millis(500));
                }
            }
        }
    }

    async fn poll_order<F>(
        &self,
        order_url: &str,
        kid: &str,
        done: F,
    ) -> Result<OrderResponse, VaelwayError>
    where
        F: Fn(&OrderResponse) -> bool,
    {
        let deadline = tokio::time::Instant::now() + DEFAULT_POLL_TIMEOUT;
        let mut backoff = StdDuration::from_millis(25);
        loop {
            let raw = self
                .signed_post_raw(order_url, None, false, Some(kid))
                .await?;
            let order: OrderResponse = serde_json::from_slice(&raw.body).map_err(|err| {
                VaelwayError::Acme(format!("invalid ACME order poll JSON: {err}"))
            })?;
            if order.status == "invalid" {
                return Err(VaelwayError::Acme(
                    "ACME order transitioned to invalid".to_owned(),
                ));
            }
            if done(&order) {
                return Ok(order);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(VaelwayError::Acme(format!(
                    "timed out polling ACME order {order_url} (last status: {})",
                    order.status
                )));
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(StdDuration::from_millis(500));
        }
    }

    async fn signed_post_raw(
        &self,
        url: &str,
        payload: Option<&serde_json::Value>,
        use_jwk: bool,
        kid: Option<&str>,
    ) -> Result<RawAcmeResponse, VaelwayError> {
        self.signed_post_with_accept(url, payload, use_jwk, kid, None)
            .await
    }

    async fn signed_post_with_accept(
        &self,
        url: &str,
        payload: Option<&serde_json::Value>,
        use_jwk: bool,
        kid: Option<&str>,
        accept: Option<&str>,
    ) -> Result<RawAcmeResponse, VaelwayError> {
        let dir = self.directory().await?;

        for attempt in 0..=MAX_BAD_NONCE_RETRIES {
            let nonce = self
                .nonce_pool
                .pop_or_fetch(&self.http, &dir.new_nonce)
                .await?;
            let body = sign_jws_flattened(
                &self.signing_key,
                &nonce,
                url,
                if use_jwk { None } else { kid },
                if use_jwk { Some(&self.jwk) } else { None },
                payload,
            )?;

            let mut req = self
                .http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
                .body(body);
            if let Some(accept_val) = accept {
                req = req.header(reqwest::header::ACCEPT, accept_val);
            }

            let resp = req.send().await.map_err(|err| {
                VaelwayError::Acme(format!("ACME POST {url} transport error: {err}"))
            })?;
            let status = resp.status();
            let headers = resp.headers().clone();
            self.nonce_pool.capture_async(&headers).await;
            let bytes = resp.bytes().await.map_err(|err| {
                VaelwayError::Acme(format!("ACME POST {url} body read error: {err}"))
            })?;

            if status.is_success() {
                return Ok(RawAcmeResponse {
                    headers,
                    body: bytes.to_vec(),
                });
            }

            let problem: Option<AcmeProblem> = serde_json::from_slice(&bytes).ok();
            let is_bad_nonce = problem.as_ref().and_then(|p| p.problem_type.as_deref())
                == Some("urn:ietf:params:acme:error:badNonce");

            if is_bad_nonce && attempt < MAX_BAD_NONCE_RETRIES {
                tracing::debug!(
                    attempt,
                    url,
                    "ACME badNonce received, retrying with fresh nonce"
                );
                continue;
            }

            let detail = problem
                .as_ref()
                .and_then(|p| p.detail.as_deref().or(p.problem_type.as_deref()))
                .map_or_else(
                    || String::from_utf8_lossy(&bytes).into_owned(),
                    ToOwned::to_owned,
                );
            let code = problem
                .and_then(|p| p.status)
                .unwrap_or_else(|| status.as_u16());
            return Err(VaelwayError::Acme(format!(
                "ACME POST {url} failed (HTTP {code}): {detail}"
            )));
        }

        Err(VaelwayError::Acme(format!(
            "ACME POST {url} exhausted badNonce retries"
        )))
    }
}

struct RawAcmeResponse {
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

/// Manages ACME issuance, renewal scheduling, expiry metrics, and Admin API certificate actions.
pub struct AcmeManager {
    config: AcmeConfig,
    client: Option<Arc<AcmeClient>>,
    store: Arc<dyn CertificateStore>,
    resolver: Arc<DynamicCertResolver>,
    dev_ca: Option<Arc<DevCa>>,
}

impl fmt::Debug for AcmeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeManager")
            .field("enabled", &self.config.enabled)
            .field("has_client", &self.client.is_some())
            .field("has_dev_ca", &self.dev_ca.is_some())
            .finish_non_exhaustive()
    }
}

impl AcmeManager {
    /// Creates a new [`AcmeManager`] wiring the optional [`AcmeClient`], store, resolver, and [`DevCa`].
    pub fn new(
        config: AcmeConfig,
        client: Option<Arc<AcmeClient>>,
        store: Arc<dyn CertificateStore>,
        resolver: Arc<DynamicCertResolver>,
        dev_ca: Option<Arc<DevCa>>,
    ) -> Self {
        Self {
            config,
            client,
            store,
            resolver,
            dev_ca,
        }
    }

    /// Updates `vaelway_cert_expiry_timestamp_seconds` Prometheus gauges for all stored certificates.
    pub async fn refresh_expiry_metrics(&self) -> Result<(), VaelwayError> {
        let certs = self.store.list().await?;
        for meta in certs {
            record_cert_expiry_metric(&meta);
        }
        Ok(())
    }

    /// Spawns the background renewal loop checking certificate expiry at `acme.check_interval`.
    pub fn spawn_renewal_loop(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let manager = Arc::clone(self);
        let interval_dur = manager
            .config
            .check_interval
            .as_duration()
            .max(StdDuration::from_secs(1));

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(err) = manager.refresh_expiry_metrics().await {
                            tracing::warn!(error = %err, "failed to refresh certificate expiry metrics");
                        }
                        if manager.config.enabled {
                            match manager.renew_all_due(false).await {
                                Ok(renewed) if !renewed.is_empty() => {
                                    tracing::info!(
                                        count = renewed.len(),
                                        "ACME background check issued/renewed certificates"
                                    );
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::warn!(error = %err, "ACME background renewal pass failed");
                                }
                            }
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }

    async fn persist_and_install(
        &self,
        cert: StoredCertificate,
    ) -> Result<CertMetadata, VaelwayError> {
        let meta = self.store.put(cert.clone()).await?;
        self.resolver.upsert_cert(&cert)?;
        record_cert_expiry_metric(&meta);
        Ok(meta)
    }
}

#[async_trait::async_trait]
impl AcmeAdminController for AcmeManager {
    async fn import_certificate(
        &self,
        request: vaelway_core::traits::CertImportRequest,
    ) -> Result<CertMetadata, VaelwayError> {
        let id = request.id.as_deref().unwrap_or("imported");
        let mut metadata =
            parse_cert_metadata(id, &request.cert_chain_pem, CertSource::Imported, false)?;
        if request.id.is_none() {
            metadata.id = metadata
                .domains
                .first()
                .cloned()
                .unwrap_or_else(|| metadata.serial_hex.clone());
        }
        crate::store::sanitize_cert_id(&metadata.id)?;
        let cert = StoredCertificate {
            metadata,
            cert_chain_pem: request.cert_chain_pem,
            private_key_pem: Zeroizing::new(request.private_key_pem.expose().to_owned()),
        };
        // Validate the complete chain and matching key before making anything persistent.
        let validator = DynamicCertResolver::new_ring();
        validator.upsert_cert(&cert)?;
        let metadata = self.store.put(cert).await?;
        self.resolver.sync_from_store(self.store.as_ref()).await?;
        record_cert_expiry_metric(&metadata);
        Ok(metadata)
    }

    async fn delete_certificate(&self, id: &str) -> Result<bool, VaelwayError> {
        let deleted = self.store.delete(id).await?;
        if deleted {
            self.resolver.sync_from_store(self.store.as_ref()).await?;
        }
        Ok(deleted)
    }
    async fn issue_domains(&self, domains: Vec<String>) -> Result<Vec<CertMetadata>, VaelwayError> {
        let client = self.client.as_ref().ok_or_else(|| {
            VaelwayError::Acme("ACME client is not enabled/configured".to_owned())
        })?;
        let stored = client.issue_certificate(&domains).await?;
        let meta = self.persist_and_install(stored).await?;
        Ok(vec![meta])
    }

    async fn renew_all_due(&self, force: bool) -> Result<Vec<CertMetadata>, VaelwayError> {
        let client = self.client.as_ref().ok_or_else(|| {
            VaelwayError::Acme("ACME client is not enabled/configured".to_owned())
        })?;

        let existing = self.store.list().await?;
        let now = OffsetDateTime::now_utc();
        let threshold = now + Duration::days(i64::from(self.config.renew_before_days));

        let mut renewed = Vec::new();
        let mut covered_domains = HashSet::new();
        let mut errors = Vec::new();

        for cert in &existing {
            record_cert_expiry_metric(cert);
            let is_acme = matches!(
                cert.source,
                CertSource::AcmeHttp01 | CertSource::AcmeTlsAlpn01 | CertSource::AcmeDns01
            );
            let is_due = force || cert.not_after <= threshold;
            if is_acme && is_due {
                let target_domains = if cert.domains.is_empty() {
                    vec![cert.id.clone()]
                } else {
                    cert.domains.clone()
                };
                // Mark attempted domains to avoid retrying a failed order in this same batch.
                for d in &target_domains {
                    covered_domains.insert(d.to_ascii_lowercase());
                }
                let result = async {
                    let fresh = client.issue_certificate(&target_domains).await?;
                    self.persist_and_install(fresh).await
                }
                .await;
                match result {
                    Ok(meta) => renewed.push(meta),
                    Err(error) => {
                        tracing::error!(cert_id = %cert.id, %error, "ACME renewal failed; continuing batch");
                        errors.push(error.to_string());
                    }
                }
            } else if is_acme || cert.not_after > now {
                for d in &cert.domains {
                    covered_domains.insert(d.to_ascii_lowercase());
                }
            }
        }

        let missing: Vec<String> = self
            .config
            .domains
            .iter()
            .filter(|d| {
                let lower = d.to_ascii_lowercase();
                !covered_domains.contains(&lower)
                    && !existing
                        .iter()
                        .any(|c| c.not_after > now && cert_matches_domain(&c.domains, d))
            })
            .cloned()
            .collect();

        for domain in missing {
            let result = async {
                let fresh = client
                    .issue_certificate(std::slice::from_ref(&domain))
                    .await?;
                self.persist_and_install(fresh).await
            }
            .await;
            match result {
                Ok(meta) => renewed.push(meta),
                Err(error) => {
                    tracing::error!(%domain, %error, "ACME issuance failed; continuing batch");
                    errors.push(error.to_string());
                }
            }
        }
        if renewed.is_empty() && !errors.is_empty() {
            return Err(VaelwayError::Acme(format!(
                "ACME batch failed: {}",
                errors.join("; ")
            )));
        }
        Ok(renewed)
    }

    async fn generate_self_signed(
        &self,
        domains: Vec<String>,
        days: u32,
    ) -> Result<CertMetadata, VaelwayError> {
        let cert = if let Some(ref ca) = self.dev_ca {
            ca.sign_leaf(&domains, Some(days))?
        } else {
            DevCa::generate_self_signed(&domains, days)?
        };
        self.persist_and_install(cert).await
    }
}

fn record_cert_expiry_metric(meta: &CertMetadata) {
    #[allow(clippy::cast_precision_loss)]
    let expiry_ts = meta.not_after.unix_timestamp() as f64;
    for domain in &meta.domains {
        metrics::gauge!("vaelway_cert_expiry_timestamp_seconds", "domain" => domain.clone())
            .set(expiry_ts);
    }
}

fn generate_p256_secret_key() -> Result<p256::SecretKey, VaelwayError> {
    for _ in 0..128 {
        let mut raw = Zeroizing::new([0_u8; 32]);
        getrandom::fill(raw.as_mut()).map_err(|err| {
            VaelwayError::Acme(format!("entropy error generating P-256 key: {err}"))
        })?;
        if let Ok(secret) = p256::SecretKey::from_slice(raw.as_slice()) {
            return Ok(secret);
        }
    }
    Err(VaelwayError::Acme(
        "failed to generate valid P-256 scalar from OS entropy".to_owned(),
    ))
}

fn load_or_create_account_key(
    account_dir: &Path,
    age: Option<&AgeEncryptionConfig>,
) -> Result<SigningKey, VaelwayError> {
    std::fs::create_dir_all(account_dir)?;
    let pem_path = account_dir.join("account.key.pem");
    let age_path = account_dir.join("account.key.age");

    if let Some(age_cfg) = age {
        if age_path.exists() {
            if age_cfg.identities.is_empty() {
                return Err(VaelwayError::Acme(
                    "ACME account key is age-encrypted but no age identity is configured"
                        .to_owned(),
                ));
            }
            let ciphertext = std::fs::read(&age_path)?;
            let plain =
                Zeroizing::new(AgeFile::decrypt(&ciphertext, &age_cfg.identities).map_err(
                    |err| VaelwayError::Acme(format!("failed to decrypt ACME account key: {err}")),
                )?);
            let pem_str = std::str::from_utf8(&plain).map_err(|err| {
                VaelwayError::Acme(format!("decrypted ACME account key is not UTF-8: {err}"))
            })?;
            return parse_p256_signing_key_pem(pem_str);
        }
        let secret = generate_p256_secret_key()?;
        let pkcs8 = secret
            .to_pkcs8_der()
            .map_err(|err| VaelwayError::Acme(format!("PKCS#8 encode error: {err}")))?;
        let key_pem = Zeroizing::new(
            pem::encode("PRIVATE KEY", pkcs8.as_bytes())
                .map_err(|err| VaelwayError::Acme(format!("PEM encode error: {err}")))?,
        );
        let encrypted =
            AgeFile::encrypt(key_pem.as_bytes(), &age_cfg.recipients).map_err(|err| {
                VaelwayError::Acme(format!("failed to age-encrypt ACME account key: {err}"))
            })?;
        write_atomic_file(&age_path, &encrypted, true)?;
        return Ok(SigningKey::from(&secret));
    }

    if pem_path.exists() {
        let pem_str = Zeroizing::new(std::fs::read_to_string(&pem_path)?);
        return parse_p256_signing_key_pem(&pem_str);
    }

    let secret = generate_p256_secret_key()?;
    let pkcs8 = secret
        .to_pkcs8_der()
        .map_err(|err| VaelwayError::Acme(format!("PKCS#8 encode error: {err}")))?;
    let key_pem = Zeroizing::new(
        pem::encode("PRIVATE KEY", pkcs8.as_bytes())
            .map_err(|err| VaelwayError::Acme(format!("PEM encode error: {err}")))?,
    );
    write_atomic_file(&pem_path, key_pem.as_bytes(), true)?;
    Ok(SigningKey::from(&secret))
}

fn parse_p256_signing_key_pem(pem_str: &str) -> Result<SigningKey, VaelwayError> {
    let der = Zeroizing::new(
        pem::decode(pem_str, "PRIVATE KEY")
            .map_err(|err| VaelwayError::Acme(format!("invalid ACME account key PEM: {err}")))?,
    );
    SigningKey::from_pkcs8_der(&der)
        .map_err(|err| VaelwayError::Acme(format!("invalid ACME P-256 PKCS#8 key: {err}")))
}

/// Computes the canonical P-256 JWK and RFC 7638 SHA-256 base64url thumbprint.
pub fn compute_jwk_and_thumbprint(signing_key: &SigningKey) -> (serde_json::Value, String) {
    let sec1 = signing_key.verifying_key().to_sec1_point(false);
    let bytes = sec1.as_bytes();
    let x = URL_SAFE_NO_PAD.encode(&bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&bytes[33..65]);

    // Lexicographical field order required by RFC 7638 §3.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    let thumbprint = URL_SAFE_NO_PAD.encode(digest);
    let jwk = serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    });
    (jwk, thumbprint)
}

fn sign_jws_flattened(
    signing_key: &SigningKey,
    nonce: &str,
    url: &str,
    kid: Option<&str>,
    jwk: Option<&serde_json::Value>,
    payload: Option<&serde_json::Value>,
) -> Result<Vec<u8>, VaelwayError> {
    let mut protected = serde_json::Map::new();
    protected.insert(
        "alg".to_owned(),
        serde_json::Value::String("ES256".to_owned()),
    );
    protected.insert(
        "nonce".to_owned(),
        serde_json::Value::String(nonce.to_owned()),
    );
    protected.insert("url".to_owned(), serde_json::Value::String(url.to_owned()));
    if let Some(kid_url) = kid {
        protected.insert(
            "kid".to_owned(),
            serde_json::Value::String(kid_url.to_owned()),
        );
    } else if let Some(jwk_val) = jwk {
        protected.insert("jwk".to_owned(), jwk_val.clone());
    } else {
        return Err(VaelwayError::Acme(
            "JWS protected header requires either kid or jwk".to_owned(),
        ));
    }

    let protected_bytes = serde_json::to_vec(&serde_json::Value::Object(protected))
        .map_err(|err| VaelwayError::Acme(format!("failed to encode JWS header: {err}")))?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(&protected_bytes);

    let payload_b64 = match payload {
        Some(val) => {
            let raw = serde_json::to_vec(val).map_err(|err| {
                VaelwayError::Acme(format!("failed to encode JWS payload: {err}"))
            })?;
            URL_SAFE_NO_PAD.encode(&raw)
        }
        None => String::new(),
    };

    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    // RFC 7515 / RFC 8555 requires fixed 64-byte IEEE P1363 (r || s), not ASN.1 DER.
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

    let jws = serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    });
    serde_json::to_vec(&jws)
        .map_err(|err| VaelwayError::Acme(format!("failed to serialize JWS body: {err}")))
}

fn build_eab_jws(
    eab_kid: &str,
    eab_hmac_key_b64: &str,
    new_account_url: &str,
    jwk: &serde_json::Value,
) -> Result<serde_json::Value, VaelwayError> {
    let key_bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(eab_hmac_key_b64.trim())
            .map_err(|err| VaelwayError::Acme(format!("invalid EAB HMAC key base64url: {err}")))?,
    );
    let protected = serde_json::json!({
        "alg": "HS256",
        "kid": eab_kid,
        "url": new_account_url,
    });
    let protected_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&protected)
            .map_err(|err| VaelwayError::Acme(format!("EAB header error: {err}")))?,
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(jwk)
            .map_err(|err| VaelwayError::Acme(format!("EAB payload error: {err}")))?,
    );
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let mac = hmac_sha256(&key_bytes, signing_input.as_bytes());
    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": URL_SAFE_NO_PAD.encode(mac),
    }))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut padded_key = Zeroizing::new([0_u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        padded_key[..32].copy_from_slice(&hashed);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36_u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5c_u8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn build_leaf_key_and_csr(
    domains: &[String],
) -> Result<(Zeroizing<String>, Vec<u8>), VaelwayError> {
    let sans = build_sans(domains)?;
    let leaf_secret = generate_p256_secret_key()?;
    let pkcs8_der = leaf_secret
        .to_pkcs8_der()
        .map_err(|err| VaelwayError::Acme(format!("failed to encode leaf PKCS#8 DER: {err}")))?;
    let leaf_key_pem = Zeroizing::new(
        pem::encode("PRIVATE KEY", pkcs8_der.as_bytes())
            .map_err(|err| VaelwayError::Acme(format!("failed to encode leaf key PEM: {err}")))?,
    );

    let key = PrivateKey::from_pkcs8_der(pkcs8_der.as_bytes())
        .map_err(|err| VaelwayError::Acme(format!("failed to attach leaf key to CSR: {err}")))?;
    let csr = RequestBuilder::new(DistinguishedName::new().common_name(&domains[0]))
        .san(sans)
        .sign(&key)
        .map_err(|err| VaelwayError::Acme(format!("failed to build PKCS#10 CSR: {err}")))?;

    Ok((leaf_key_pem, csr.into_der()))
}

fn build_tls_alpn01_cert(
    id_type: &str,
    identifier_value: &str,
    key_authorization: &str,
) -> Result<(String, Zeroizing<String>), VaelwayError> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let mut der_octet_string = Vec::with_capacity(34);
    der_octet_string.push(0x04);
    der_octet_string.push(0x20);
    der_octet_string.extend_from_slice(&digest);

    let san = if id_type == "ip" {
        let ip: IpAddr = identifier_value.parse().map_err(|err| {
            VaelwayError::Acme(format!("invalid IP identifier '{identifier_value}': {err}"))
        })?;
        neotales_x509::SubjectAltName::Ip(ip)
    } else {
        neotales_x509::SubjectAltName::Dns(identifier_value.to_owned())
    };

    let now = OffsetDateTime::now_utc();
    let key = PrivateKey::generate_p256()
        .map_err(|err| VaelwayError::Acme(format!("failed to generate TLS-ALPN-01 key: {err}")))?;
    let validity = Validity::new(now - Duration::minutes(5), now + Duration::hours(24))
        .map_err(|err| VaelwayError::Acme(format!("invalid TLS-ALPN-01 validity: {err}")))?;
    let certificate = CertificateBuilder::new(
        DistinguishedName::new().common_name(identifier_value),
        validity,
    )
    .san(vec![san])
    .extra_extension(OID_ACME_IDENTIFIER, true, der_octet_string)
    .map_err(|err| VaelwayError::Acme(format!("invalid TLS-ALPN-01 extension: {err}")))?
    .self_sign(&key)
    .map_err(|err| VaelwayError::Acme(format!("failed to build TLS-ALPN-01 cert: {err}")))?;

    Ok((
        certificate
            .to_pem()
            .map_err(|err| VaelwayError::Acme(err.to_string()))?,
        key.to_pkcs8_pem()
            .map_err(|err| VaelwayError::Acme(err.to_string()))?,
    ))
}

/// Keeps unused imports quiet if `AcmeClient` directory path helper is needed by callers.
#[allow(dead_code)]
fn _account_dir_hint(state_dir: &Path) -> PathBuf {
    state_dir.join("acme")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwk_thumbprint_and_es256_jws_verify() {
        use p256::ecdsa::VerifyingKey;
        use p256::ecdsa::signature::Verifier as _;

        let secret = generate_p256_secret_key().expect("gen key");
        let signing = SigningKey::from(&secret);
        let (jwk, thumbprint) = compute_jwk_and_thumbprint(&signing);

        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(thumbprint.len(), 43); // 32 bytes base64url no-pad

        let payload = serde_json::json!({"termsOfServiceAgreed": true});
        let raw = sign_jws_flattened(
            &signing,
            "nonce-123",
            "https://acme.test/new-account",
            None,
            Some(&jwk),
            Some(&payload),
        )
        .expect("sign jws");

        let parsed: serde_json::Value = serde_json::from_slice(&raw).expect("parse jws");
        let protected_b64 = parsed["protected"].as_str().unwrap();
        let payload_b64 = parsed["payload"].as_str().unwrap();
        let sig_b64 = parsed["signature"].as_str().unwrap();

        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).expect("decode sig");
        assert_eq!(sig_bytes.len(), 64);

        let sig = Signature::from_slice(&sig_bytes).expect("parse P1363 sig");
        let vk = VerifyingKey::from(&signing);
        let msg = format!("{protected_b64}.{payload_b64}");
        vk.verify(msg.as_bytes(), &sig)
            .expect("verify ES256 signature");
    }

    #[test]
    fn http01_registry_guard_cleans_up_on_drop() {
        let reg = Arc::new(AcmeChallengeRegistry::new());
        {
            let _guard = reg.register_http01("tok-1", "tok-1.thumb");
            assert_eq!(
                reg.get_http01_key_authorization("tok-1").as_deref(),
                Some("tok-1.thumb")
            );
        }
        assert!(reg.get_http01_key_authorization("tok-1").is_none());
    }

    #[test]
    fn tls_alpn01_cert_contains_critical_acme_identifier_extension() {
        let key_auth = "token-abc.thumbprint-xyz";
        let (cert_pem, _key_pem) =
            build_tls_alpn01_cert("dns", "app.example.com", key_auth).expect("build alpn cert");
        let der = pem::decode_der(&cert_pem, "CERTIFICATE").expect("decode cert");
        let (_, x509) = x509_parser::parse_x509_certificate(&der).expect("parse x509");

        let ext = x509
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == OID_ACME_IDENTIFIER)
            .expect("id-pe-acmeIdentifier extension present");
        assert!(ext.critical);
        let expected_digest = Sha256::digest(key_auth.as_bytes());
        assert_eq!(ext.value.len(), 34);
        assert_eq!(&ext.value[..2], &[0x04, 0x20]);
        assert_eq!(&ext.value[2..], expected_digest.as_slice());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dns_cleanup_guard_runs_exec_cleanup_on_failure_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let record_path = dir.path().join("cleanup.txt");
        let script = dir.path().join("hook.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             if [ \"${VAELWAY_DNS_ACTION:-}\" = \"cleanup\" ]; then printf '%s' \"${VAELWAY_DNS_HANDLE_ID:-}\" > \"$WU23_GUARD_FILE\"; fi\n\
             if [ \"${VAELWAY_DNS_ACTION:-}\" = \"present\" ]; then printf 'guard-rec-1\\n'; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg: vaelway_core::config::AcmeDnsConfig = serde_json::from_value(serde_json::json!({
            "provider":"exec","program":script,"env":{"WU23_GUARD_FILE":record_path}
        }))
        .unwrap();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(
                (*crate::resolver::build_upstream_tls_config(
                    &vaelway_core::config::UpstreamTlsConfig::default(),
                )
                .unwrap())
                .clone(),
            )
            .build()
            .unwrap();
        let provider = crate::dns::build_dns01_provider(&cfg, client).unwrap();
        let record = crate::dns::Dns01Record {
            fqdn: crate::dns::dns01_fqdn("example.com"),
            domain: "example.com".into(),
            value: "digest".into(),
            ttl: 60,
        };
        let handle = provider.present(&record).await.unwrap();
        assert_eq!(handle.provider_record_id.as_deref(), Some("guard-rec-1"));
        let mut guard = DnsCleanupGuard {
            provider,
            handle: Some(handle),
        };
        guard.cleanup().await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&record_path).unwrap(),
            "guard-rec-1"
        );
    }
}
