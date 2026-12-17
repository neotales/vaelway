//! Shared OIDC Authorization Code + PKCE (`S256`) client: discovery,
//! transaction/session cookie sealing with `ring` AES-256-GCM, token
//! exchange, and ID-token verification through the shared JWKS cache.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

use vaelway_core::config::{JwtAuthConfig, OidcConfig};
use vaelway_core::types::{REDACTED_SENTINEL, SecretString};

use crate::http_client::{BoundedFetchResponse, OutboundPolicy, SafeOutboundClient};
use crate::jwt::{JwksCache, JwtVerifier, VerifiedJwtClaims};

/// Transaction cookie lifetime in seconds.
pub const TX_TTL_SECS: i64 = 300;
/// Encoded session-cookie byte ceiling.
pub const MAX_SESSION_COOKIE_BYTES: usize = 3800;
/// Discovery document byte ceiling.
const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
/// Discovery cache lifetime.
const DISCOVERY_TTL: std::time::Duration = std::time::Duration::from_mins(15);
const HKDF_INFO: &[u8] = b"vaelway-oidc-v1";

/// OIDC failure distinguished for HTTP status mapping. Messages never carry secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcError {
    /// Missing, malformed, forged, or expired material (`401`).
    Unauthorized(String),
    /// Authenticated user lacks a required group (`403`).
    Forbidden(String),
    /// Discovery/token/JWKS endpoint unavailable (`503`).
    Unavailable(String),
}

impl OidcError {
    /// HTTP status code this failure maps to.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::Unavailable(_) => 503,
        }
    }
    fn unauthorized(message: &str) -> Self {
        Self::Unauthorized(message.to_owned())
    }
    fn unavailable(message: &str) -> Self {
        Self::Unavailable(message.to_owned())
    }
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(m) | Self::Forbidden(m) | Self::Unavailable(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for OidcError {}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Constant-time byte equality (lengths are not secret here).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Extracts cookie `name` from a single raw `Cookie` header value.
#[must_use]
pub fn parse_cookie_value(raw: &str, name: &str) -> Option<String> {
    raw.split(';').find_map(|part| {
        let (key, val) = part.trim().split_once('=')?;
        (key.trim() == name).then(|| val.trim().to_owned())
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..=i + 2]).unwrap_or_default();
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extracts query parameter `name` (percent- and `+`-decoded) from `query`.
#[must_use]
pub fn parse_query_param(query: Option<&str>, name: &str) -> Option<String> {
    query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (percent_decode(k) == name).then(|| percent_decode(v))
        })
    })
}

/// Enforces OIDC Core 1.0 §3.1.3.7 `azp` validation for ID tokens.
fn validate_azp_claim(claims: &VerifiedJwtClaims, client_id: &str) -> Result<(), OidcError> {
    match claims.raw_claims.get("azp") {
        Some(Value::String(azp)) => {
            if azp != client_id {
                return Err(OidcError::unauthorized("azp mismatch"));
            }
        }
        Some(_) => return Err(OidcError::unauthorized("azp mismatch")),
        None => {
            if claims.aud.len() > 1 {
                return Err(OidcError::unauthorized(
                    "azp required for multiple audiences",
                ));
            }
        }
    }
    Ok(())
}

/// Generates `n_bytes` of CSPRNG output as base64url-no-pad (32 bytes -> 43 chars).
///
/// # Errors
///
/// Returns [`OidcError::Unavailable`] when the CSPRNG fill fails.
pub fn generate_random_token(n_bytes: usize) -> Result<String, OidcError> {
    let mut buf = vec![0_u8; n_bytes];
    getrandom::fill(&mut buf).map_err(|_| OidcError::unavailable("random generation failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// PKCE `S256` challenge: `BASE64URL_NOPAD(SHA256(verifier))`.
#[must_use]
pub fn pkce_challenge_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Sanitizes a post-login redirect target to a safe relative path, else `"/"`.
#[must_use]
pub fn sanitize_return_to(raw: &str) -> String {
    let ok = raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.starts_with("/\\")
        && !raw.contains('\\')
        && !raw
            .chars()
            .any(|c| c.is_control() || c == '\r' || c == '\n' || c == '\0');
    if ok { raw.to_owned() } else { "/".to_owned() }
}

struct KeyLen(usize);
impl ring::hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive_key(secret: &str) -> Result<[u8; 32], OidcError> {
    if secret.len() < 32 || secret == REDACTED_SENTINEL {
        return Err(OidcError::unavailable("cookie secret is too weak"));
    }
    let salt = Salt::new(HKDF_SHA256, HKDF_INFO);
    let prk = salt.extract(secret.as_bytes());
    let mut okm = [0_u8; 32];
    prk.expand(&[HKDF_INFO], KeyLen(32))
        .and_then(|h| h.fill(&mut okm))
        .map_err(|_| OidcError::unavailable("cookie key derivation failed"))?;
    Ok(okm)
}

fn aad(cookie_name: &str, purpose: &str) -> Vec<u8> {
    format!("{cookie_name}:{purpose}").into_bytes()
}

fn aad_bound(cookie_name: &str, purpose: &str, issuer: &str, client_id: &str) -> Vec<u8> {
    format!("{cookie_name}\0{purpose}\0{issuer}\0{client_id}").into_bytes()
}

/// Seals `plaintext` bound to AAD including `issuer` and `client_id`.
///
/// # Errors
///
/// Returns [`OidcError::Unavailable`] when the secret is too weak/redacted or key derivation/encryption fails.
pub fn seal_cookie_bound(
    secret: &str,
    cookie_name: &str,
    purpose: &str,
    issuer: &str,
    client_id: &str,
    plaintext: &[u8],
) -> Result<String, OidcError> {
    seal_cookie_aad(
        secret,
        aad_bound(cookie_name, purpose, issuer, client_id),
        plaintext,
    )
}

/// Opens a cookie sealed by [`seal_cookie_bound`].
///
/// # Errors
///
/// Returns [`OidcError::Unauthorized`] for malformed or forged cookies and [`OidcError::Unavailable`] when the secret is too weak/redacted.
pub fn open_cookie_bound(
    secret: &str,
    cookie_name: &str,
    purpose: &str,
    issuer: &str,
    client_id: &str,
    encoded: &str,
) -> Result<Vec<u8>, OidcError> {
    open_cookie_aad(
        secret,
        aad_bound(cookie_name, purpose, issuer, client_id),
        encoded,
    )
}

fn seal_cookie_aad(
    secret: &str,
    aad_bytes: Vec<u8>,
    plaintext: &[u8],
) -> Result<String, OidcError> {
    let key_bytes = derive_key(secret)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| OidcError::unavailable("cookie key derivation failed"))?,
    );
    let mut nonce_bytes = [0_u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| OidcError::unavailable("random generation failed"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut ciphertext = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad_bytes), &mut ciphertext)
        .map_err(|_| OidcError::unavailable("cookie sealing failed"))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

fn open_cookie_aad(secret: &str, aad_bytes: Vec<u8>, encoded: &str) -> Result<Vec<u8>, OidcError> {
    if encoded.is_empty() || encoded.len() > 8192 {
        return Err(OidcError::unauthorized("invalid cookie"));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| OidcError::unauthorized("invalid cookie"))?;
    if raw.len() <= 12 + 16 {
        return Err(OidcError::unauthorized("invalid cookie"));
    }
    let (nonce_bytes, ciphertext_slice) = raw.split_at(12);
    let mut ciphertext = ciphertext_slice.to_vec();
    let mut nonce_arr = [0_u8; 12];
    nonce_arr.copy_from_slice(nonce_bytes);
    let key_bytes = derive_key(secret)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| OidcError::unavailable("cookie key derivation failed"))?,
    );
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let opened_len = key
        .open_in_place(nonce, Aad::from(aad_bytes), &mut ciphertext)
        .map_err(|_| OidcError::unauthorized("invalid cookie"))?
        .len();
    ciphertext.truncate(opened_len);
    Ok(ciphertext)
}

/// Seals `plaintext` as `base64url_nopad(nonce || ciphertext_with_tag)` bound
/// to AAD `{cookie_name}:{purpose}` (purpose `"tx"` or `"session"`).
///
/// # Errors
///
/// Returns [`OidcError::Unavailable`] when the secret is too weak/redacted or key derivation/encryption fails.
pub fn seal_cookie(
    secret: &str,
    cookie_name: &str,
    purpose: &str,
    plaintext: &[u8],
) -> Result<String, OidcError> {
    let key_bytes = derive_key(secret)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| OidcError::unavailable("cookie key derivation failed"))?,
    );
    let mut nonce_bytes = [0_u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| OidcError::unavailable("random generation failed"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut ciphertext = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad(cookie_name, purpose)), &mut ciphertext)
        .map_err(|_| OidcError::unavailable("cookie sealing failed"))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

/// Opens a cookie sealed by [`seal_cookie`]; any tamper or cross-purpose
/// (`tx` vs `session`) replay is rejected.
///
/// # Errors
///
/// Returns [`OidcError::Unauthorized`] for malformed or forged cookies and [`OidcError::Unavailable`] when the secret is too weak/redacted.
pub fn open_cookie(
    secret: &str,
    cookie_name: &str,
    purpose: &str,
    encoded: &str,
) -> Result<Vec<u8>, OidcError> {
    if encoded.is_empty() || encoded.len() > 8192 {
        return Err(OidcError::unauthorized("invalid cookie"));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| OidcError::unauthorized("invalid cookie"))?;
    if raw.len() <= 12 + 16 {
        return Err(OidcError::unauthorized("invalid cookie"));
    }
    let (nonce_bytes, ciphertext_slice) = raw.split_at(12);
    let mut ciphertext = ciphertext_slice.to_vec();
    let mut nonce_arr = [0_u8; 12];
    nonce_arr.copy_from_slice(nonce_bytes);
    let key_bytes = derive_key(secret)?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| OidcError::unavailable("cookie key derivation failed"))?,
    );
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let opened_len = key
        .open_in_place(nonce, Aad::from(aad(cookie_name, purpose)), &mut ciphertext)
        .map_err(|_| OidcError::unauthorized("invalid cookie"))?
        .len();
    ciphertext.truncate(opened_len);
    Ok(ciphertext)
}

/// Cookie name for a purpose: `session` -> `cookie_name`, `tx` -> `{cookie_name}_tx`.
#[must_use]
pub fn cookie_name_for(config: &OidcConfig, purpose: &str) -> String {
    if purpose == "tx" {
        format!("{}_tx", config.cookie_name)
    } else {
        config.cookie_name.clone()
    }
}

/// Sealed transaction state carried in the short-lived tx cookie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcTransaction {
    /// Anti-CSRF state value.
    pub state: String,
    /// ID-token nonce value.
    pub nonce: String,
    /// PKCE `code_verifier`.
    pub pkce_verifier: String,
    /// Sanitized post-login return path.
    pub return_to: String,
    /// Expiry (Unix seconds).
    pub exp: i64,
}

/// Sealed browser session. Stores only `sub`, `groups`, and claims named in
/// `forward_claims_headers` — never access/refresh tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSession {
    /// Subject (`sub` claim).
    pub sub: String,
    /// Forwarded claims only (claim key -> string value).
    pub claims: BTreeMap<String, String>,
    /// Groups extracted from `groups_claim`.
    pub groups: Vec<String>,
    /// Expiry (Unix seconds).
    pub exp: i64,
    /// Issued-at (Unix seconds).
    pub iat: i64,
}

/// OIDC discovery document (subset used by the client).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcDiscoveryDocument {
    /// Issuer identifier (must equal the configured issuer verbatim).
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// JWKS URI.
    pub jwks_uri: String,
}

type DiscoveryEntry = Arc<tokio::sync::Mutex<Option<(OidcDiscoveryDocument, Instant)>>>;

/// Per-issuer discovery cache keyed by `(issuer, allow_insecure_http,
/// allow_private_ips)` so stricter policies cannot inherit documents cached
/// under permissive policies. Single-flight fetches, 15-minute TTL.
#[derive(Debug, Default)]
pub struct OidcDiscoveryCache {
    entries: Mutex<BTreeMap<(String, bool, bool), DiscoveryEntry>>,
}

impl OidcDiscoveryCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn entry_for(&self, config: &OidcConfig) -> DiscoveryEntry {
        let key = (
            config.issuer.clone(),
            config.allow_insecure_http,
            config.allow_private_ips,
        );
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    }

    /// Returns a cached or freshly fetched discovery document for `config.issuer`.
    pub async fn get_document(
        &self,
        config: &OidcConfig,
    ) -> Result<OidcDiscoveryDocument, OidcError> {
        let entry = self.entry_for(config);
        let mut guard = entry.lock().await;
        if let Some((doc, fetched)) = guard.as_ref()
            && fetched.elapsed() < DISCOVERY_TTL
        {
            return Ok(doc.clone());
        }
        let doc = fetch_discovery(config).await?;
        *guard = Some((doc.clone(), Instant::now()));
        Ok(doc)
    }
}

async fn fetch_discovery(config: &OidcConfig) -> Result<OidcDiscoveryDocument, OidcError> {
    let endpoint_ok = |url: &str| {
        !url.chars().any(|c| c.is_whitespace() || c.is_control())
            && (url.starts_with("https://")
                || (config.allow_insecure_http && url.starts_with("http://")))
            && url.split_once("://").is_some_and(|(_, r)| {
                !r.split(['/', '?', '#'])
                    .next()
                    .unwrap_or_default()
                    .is_empty()
            })
    };
    if !endpoint_ok(&config.issuer) {
        return Err(OidcError::unavailable("issuer URL is not permitted"));
    }
    let policy = OutboundPolicy {
        allow_insecure_http: config.allow_insecure_http,
        allow_private_ips: config.allow_private_ips,
        allow_link_local: false,
        connect_timeout: std::time::Duration::from_secs(5),
        request_timeout: std::time::Duration::from_secs(10),
        max_response_bytes: MAX_DISCOVERY_BYTES as u64,
        custom_ca_pem: None,
    };
    let client = SafeOutboundClient::build(policy)
        .map_err(|_| OidcError::unavailable("discovery client unavailable"))?;
    let url = format!(
        "{}/.well-known/openid-configuration",
        config.issuer.trim_end_matches('/')
    );
    let response = client
        .get_bounded(&url, &BTreeMap::new(), None, None)
        .await
        .map_err(|_| OidcError::unavailable("discovery fetch failed"))?;
    let body = match response {
        BoundedFetchResponse::Modified { body, .. } => body,
        BoundedFetchResponse::NotModified { .. } => {
            return Err(OidcError::unavailable("discovery fetch failed"));
        }
    };
    let doc: OidcDiscoveryDocument = serde_json::from_slice(&body)
        .map_err(|_| OidcError::unavailable("discovery document is invalid"))?;
    if doc.issuer != config.issuer {
        return Err(OidcError::unavailable("discovery issuer mismatch"));
    }
    for endpoint in [
        &doc.authorization_endpoint,
        &doc.token_endpoint,
        &doc.jwks_uri,
    ] {
        if !endpoint_ok(endpoint) {
            return Err(OidcError::unavailable(
                "discovery endpoint is not permitted",
            ));
        }
    }
    Ok(doc)
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            other => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

fn extract_groups(claims: &serde_json::Map<String, Value>, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Result of starting a login redirect.
#[derive(Clone, Debug)]
pub struct LoginStart {
    /// Absolute `IdP` authorization URL to redirect the browser to.
    pub authorization_url: String,
    /// Transaction to seal into the tx cookie.
    pub transaction: OidcTransaction,
    /// Sealed tx cookie value.
    pub tx_cookie_value: String,
}

/// Result of a successful callback.
#[derive(Clone, Debug)]
pub struct CallbackOutcome {
    /// Built session (also sealed in `session_cookie_value`).
    pub session: OidcSession,
    /// Sealed session cookie value.
    pub session_cookie_value: String,
    /// Sanitized return path from the transaction.
    pub return_to: String,
    /// `email` claim when present (not stored in the session cookie unless forwarded).
    pub email: Option<String>,
    /// Matched groups.
    pub groups: Vec<String>,
}

/// Shared OIDC client holding the JWKS and discovery caches.
#[derive(Clone, Debug)]
pub struct OidcClient {
    jwks_cache: Arc<JwksCache>,
    discovery: Arc<OidcDiscoveryCache>,
}

impl Default for OidcClient {
    fn default() -> Self {
        Self::new(Arc::new(JwksCache::new(None)))
    }
}

impl OidcClient {
    /// Creates a client backed by `jwks_cache` and a fresh discovery cache.
    #[must_use]
    pub fn new(jwks_cache: Arc<JwksCache>) -> Self {
        Self {
            jwks_cache,
            discovery: Arc::new(OidcDiscoveryCache::new()),
        }
    }

    /// Returns the shared JWKS cache.
    #[must_use]
    pub fn jwks_cache(&self) -> &Arc<JwksCache> {
        &self.jwks_cache
    }

    /// Returns the discovery cache.
    #[must_use]
    pub fn discovery_cache(&self) -> &Arc<OidcDiscoveryCache> {
        &self.discovery
    }

    /// Builds a `Set-Cookie` header for `purpose` (`"session"` or `"tx"`).
    #[must_use]
    pub fn build_set_cookie_header(
        &self,
        config: &OidcConfig,
        purpose: &str,
        value: &str,
        secure: bool,
        max_age: u64,
    ) -> String {
        format!(
            "{}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{}",
            cookie_name_for(config, purpose),
            if secure { "; Secure" } else { "" }
        )
    }

    /// Builds a clearing `Set-Cookie` header for `purpose`.
    #[must_use]
    pub fn build_clear_cookie_header(
        &self,
        config: &OidcConfig,
        purpose: &str,
        secure: bool,
    ) -> String {
        format!(
            "{}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{}",
            cookie_name_for(config, purpose),
            if secure { "; Secure" } else { "" }
        )
    }

    /// Starts a login: fetches discovery, mints state/nonce/PKCE verifier,
    /// seals the transaction cookie, and builds the authorization redirect.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Unavailable`] when discovery or token generation fails and [`OidcError::Unauthorized`] when sealing the transaction cookie fails.
    pub async fn start_login(
        &self,
        config: &OidcConfig,
        return_to: &str,
    ) -> Result<LoginStart, OidcError> {
        let doc = self.discovery.get_document(config).await?;
        let mut transaction = OidcTransaction {
            state: generate_random_token(32)?,
            nonce: generate_random_token(32)?,
            pkce_verifier: generate_random_token(32)?,
            return_to: sanitize_return_to(return_to),
            exp: now_unix().saturating_add(TX_TTL_SECS),
        };
        let tx_json = serde_json::to_vec(&transaction)
            .map_err(|_| OidcError::unavailable("transaction encoding failed"))?;
        let mut tx_cookie_value = seal_cookie_bound(
            config.cookie_secret.expose(),
            &config.cookie_name,
            "tx",
            &config.issuer,
            &config.client_id,
            &tx_json,
        )?;
        if tx_cookie_value.len() >= MAX_SESSION_COOKIE_BYTES && transaction.return_to != "/" {
            "/".clone_into(&mut transaction.return_to);
            let tx_json = serde_json::to_vec(&transaction)
                .map_err(|_| OidcError::unavailable("transaction encoding failed"))?;
            tx_cookie_value = seal_cookie_bound(
                config.cookie_secret.expose(),
                &config.cookie_name,
                "tx",
                &config.issuer,
                &config.client_id,
                &tx_json,
            )?;
        }
        let scope = config.scopes.join(" ");
        let challenge = pkce_challenge_s256(&transaction.pkce_verifier);
        let separator = if doc.authorization_endpoint.contains('?') {
            "&"
        } else {
            "?"
        };
        let authorization_url = format!(
            "{}{}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            doc.authorization_endpoint,
            separator,
            percent_encode(&config.client_id),
            percent_encode(&config.redirect_url),
            percent_encode(&scope),
            percent_encode(&transaction.state),
            percent_encode(&transaction.nonce),
            percent_encode(&challenge),
        );
        Ok(LoginStart {
            authorization_url,
            transaction,
            tx_cookie_value,
        })
    }

    /// Completes a callback: authenticates the tx cookie, compares state,
    /// exchanges the code, verifies the ID token (signature, iss, aud, exp,
    /// nonce), enforces required groups, and seals a session cookie.
    #[expect(
        clippy::too_many_lines,
        reason = "ordered OIDC callback verification steps"
    )]
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Unauthorized`] for missing/invalid code, state, transaction cookie, or ID token; [`OidcError::Forbidden`] when a required group is missing; and [`OidcError::Unavailable`] when discovery/token/JWKS endpoints fail.
    pub async fn complete_callback(
        &self,
        config: &OidcConfig,
        tx_cookie_value: &str,
        code: &str,
        state: &str,
    ) -> Result<CallbackOutcome, OidcError> {
        if code.is_empty() {
            return Err(OidcError::unauthorized("missing authorization code"));
        }
        let tx_bytes = open_cookie_bound(
            config.cookie_secret.expose(),
            &config.cookie_name,
            "tx",
            &config.issuer,
            &config.client_id,
            tx_cookie_value,
        )?;
        let tx: OidcTransaction = serde_json::from_slice(&tx_bytes)
            .map_err(|_| OidcError::unauthorized("invalid transaction cookie"))?;
        if tx.exp < now_unix() {
            return Err(OidcError::unauthorized("transaction expired"));
        }
        if !bool::from(tx.state.as_bytes().ct_eq(state.as_bytes())) {
            return Err(OidcError::unauthorized("state mismatch"));
        }

        let doc = self.discovery.get_document(config).await?;

        // Token exchange (client_secret_basic when a secret is configured,
        // otherwise public-client PKCE with client_id in the form).
        let mut form: BTreeMap<String, String> = BTreeMap::new();
        form.insert("grant_type".to_owned(), "authorization_code".to_owned());
        form.insert("code".to_owned(), code.to_owned());
        form.insert("redirect_uri".to_owned(), config.redirect_url.clone());
        form.insert("code_verifier".to_owned(), tx.pkce_verifier.clone());
        let mut headers: BTreeMap<String, SecretString> = BTreeMap::new();
        if let Some(secret) = &config.client_secret {
            let basic = STANDARD.encode(format!("{}:{}", config.client_id, secret.expose()));
            headers.insert(
                "Authorization".to_owned(),
                SecretString::new(format!("Basic {basic}")),
            );
        } else {
            form.insert("client_id".to_owned(), config.client_id.clone());
        }
        let policy = OutboundPolicy {
            allow_insecure_http: config.allow_insecure_http,
            allow_private_ips: config.allow_private_ips,
            allow_link_local: false,
            connect_timeout: std::time::Duration::from_secs(5),
            request_timeout: std::time::Duration::from_secs(10),
            max_response_bytes: 256 * 1024,
            custom_ca_pem: None,
        };
        let client = SafeOutboundClient::build(policy)
            .map_err(|_| OidcError::unavailable("token client unavailable"))?;
        let token_body = client
            .post_form_bounded(&doc.token_endpoint, &headers, &form)
            .await
            .map_err(|_| OidcError::unavailable("token exchange failed"))?;
        let token_json: Value = serde_json::from_slice(&token_body)
            .map_err(|_| OidcError::unavailable("token response is invalid"))?;
        let id_token = token_json
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| OidcError::unavailable("token response missing id_token"))?;

        let jwt_config = JwtAuthConfig {
            jwks_url: Some(doc.jwks_uri.clone()),
            issuer: Some(doc.issuer.clone()),
            audience: Some(config.client_id.clone()),
            allow_insecure_http: config.allow_insecure_http,
            allow_private_ips: config.allow_private_ips,
            ..JwtAuthConfig::default()
        };
        let verifier = JwtVerifier::new(jwt_config, self.jwks_cache.clone());
        let claims = verifier
            .verify_with_nonce(id_token, Some(&tx.nonce))
            .await
            .map_err(|err| match err {
                crate::jwt::JwtVerifyError::Unavailable(m) => OidcError::Unavailable(m),
                crate::jwt::JwtVerifyError::Forbidden(m) => OidcError::Forbidden(m),
                crate::jwt::JwtVerifyError::Unauthorized(m) => OidcError::Unauthorized(m),
            })?;
        validate_azp_claim(&claims, &config.client_id)?;
        // Constant-time nonce equality against the transaction cookie.
        let nonce_claim = claims
            .raw_claims
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !bool::from(nonce_claim.as_bytes().ct_eq(tx.nonce.as_bytes())) {
            return Err(OidcError::unauthorized("nonce mismatch"));
        }
        let sub = claims.sub.clone().unwrap_or_default();
        if sub.is_empty() {
            return Err(OidcError::unauthorized("id_token missing sub"));
        }
        let groups = extract_groups(&claims.raw_claims, &config.groups_claim);
        if !config.required_groups.is_empty()
            && !groups.iter().any(|g| config.required_groups.contains(g))
        {
            return Err(OidcError::Forbidden("required group is missing".to_owned()));
        }
        let now = now_unix();
        let ttl_secs =
            i64::try_from(config.session_ttl.as_duration().as_secs()).unwrap_or(i64::MAX);
        let exp = claims.exp.min(now.saturating_add(ttl_secs));
        let stored_claims: BTreeMap<String, String> = config
            .forward_claims_headers
            .keys()
            .filter_map(|claim| claims.claim_string(claim).map(|v| (claim.clone(), v)))
            .collect();
        let session = OidcSession {
            sub,
            claims: stored_claims,
            groups: groups.clone(),
            exp,
            iat: claims.iat.unwrap_or(now),
        };
        let session_json = serde_json::to_vec(&session)
            .map_err(|_| OidcError::unavailable("session encoding failed"))?;
        let session_cookie_value = seal_cookie_bound(
            config.cookie_secret.expose(),
            &config.cookie_name,
            "session",
            &config.issuer,
            &config.client_id,
            &session_json,
        )?;
        if session_cookie_value.len() >= MAX_SESSION_COOKIE_BYTES {
            return Err(OidcError::unauthorized("session cookie too large"));
        }
        Ok(CallbackOutcome {
            session,
            session_cookie_value,
            return_to: sanitize_return_to(&tx.return_to),
            email: claims.claim_string("email"),
            groups,
        })
    }

    /// Verifies a sealed session cookie and returns the session when unexpired.
    pub fn verify_session_cookie(
        &self,
        config: &OidcConfig,
        cookie_value: &str,
    ) -> Result<OidcSession, OidcError> {
        let bytes = open_cookie_bound(
            config.cookie_secret.expose(),
            &config.cookie_name,
            "session",
            &config.issuer,
            &config.client_id,
            cookie_value,
        )?;
        let session: OidcSession = serde_json::from_slice(&bytes)
            .map_err(|_| OidcError::unauthorized("invalid session cookie"))?;
        if session.exp <= now_unix() {
            return Err(OidcError::unauthorized("session expired"));
        }
        if !config.required_groups.is_empty()
            && !session
                .groups
                .iter()
                .any(|g| config.required_groups.contains(g))
        {
            return Err(OidcError::Forbidden("required group is missing".to_owned()));
        }
        Ok(session)
    }

    /// Seals a session into `base64url_nopad(nonce || ciphertext)` for `config`.
    pub fn seal_session_cookie(
        &self,
        config: &OidcConfig,
        session: &OidcSession,
    ) -> Result<String, OidcError> {
        let json = serde_json::to_vec(session)
            .map_err(|_| OidcError::unavailable("session encoding failed"))?;
        let value = seal_cookie_bound(
            config.cookie_secret.expose(),
            &config.cookie_name,
            "session",
            &config.issuer,
            &config.client_id,
            &json,
        )?;
        if value.len() >= MAX_SESSION_COOKIE_BYTES {
            return Err(OidcError::unauthorized("session cookie too large"));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef0123";

    #[test]
    fn cookie_roundtrip_tamper_and_cross_purpose_rejection() {
        let sealed = seal_cookie(SECRET, "vaelway_oidc", "session", b"hello").unwrap();
        assert_eq!(
            open_cookie(SECRET, "vaelway_oidc", "session", &sealed).unwrap(),
            b"hello"
        );
        // Cross-purpose AAD rejection.
        assert!(open_cookie(SECRET, "vaelway_oidc", "tx", &sealed).is_err());
        // Cross-cookie-name rejection.
        assert!(open_cookie(SECRET, "other", "session", &sealed).is_err());
        // Tamper rejection.
        let mut tampered = sealed.clone();
        tampered.replace_range(0..1, if &tampered[0..1] == "A" { "B" } else { "A" });
        assert!(open_cookie(SECRET, "vaelway_oidc", "session", &tampered).is_err());
        // Wrong secret rejection.
        assert!(
            open_cookie(
                "wrong-secret-wrong-secret-wrong",
                "vaelway_oidc",
                "session",
                &sealed
            )
            .is_err()
        );
    }

    #[test]
    fn bound_cookie_aad_binds_issuer_and_client_id() {
        for purpose in ["session", "tx"] {
            let sealed = seal_cookie_bound(
                SECRET,
                "vaelway_oidc",
                purpose,
                "https://issuer-a.example",
                "client-a",
                b"hello",
            )
            .unwrap();
            assert!(
                open_cookie_bound(
                    SECRET,
                    "vaelway_oidc",
                    purpose,
                    "https://issuer-a.example",
                    "client-a",
                    &sealed
                )
                .is_ok()
            );
            assert!(
                open_cookie_bound(
                    SECRET,
                    "vaelway_oidc",
                    purpose,
                    "https://issuer-b.example",
                    "client-a",
                    &sealed
                )
                .is_err()
            );
            assert!(
                open_cookie_bound(
                    SECRET,
                    "vaelway_oidc",
                    purpose,
                    "https://issuer-a.example",
                    "client-b",
                    &sealed
                )
                .is_err()
            );
        }
        // Session-cookie API: sealed under config A fails under config B.
        let client = OidcClient::default();
        let base = OidcConfig {
            issuer: "https://issuer-a.example".to_owned(),
            client_id: "client-a".to_owned(),
            cookie_secret: SecretString::new(SECRET),
            ..OidcConfig::default()
        };
        let session = OidcSession {
            sub: "u".to_owned(),
            claims: BTreeMap::new(),
            groups: vec![],
            exp: now_unix() + 3600,
            iat: now_unix(),
        };
        let value = client.seal_session_cookie(&base, &session).unwrap();
        for mutated in [
            OidcConfig {
                issuer: "https://issuer-b.example".to_owned(),
                ..base.clone()
            },
            OidcConfig {
                client_id: "client-b".to_owned(),
                ..base
            },
        ] {
            assert!(client.verify_session_cookie(&mutated, &value).is_err());
        }
    }

    #[test]
    fn sanitize_return_to_blocks_open_redirects() {
        assert_eq!(sanitize_return_to("/dashboard?x=1"), "/dashboard?x=1");
        assert_eq!(sanitize_return_to("//evil.com"), "/");
        assert_eq!(sanitize_return_to("/\\evil.com"), "/");
        assert_eq!(sanitize_return_to("https://evil.com"), "/");
        assert_eq!(sanitize_return_to("/ok\r\nLocation: https://evil.com"), "/");
        assert_eq!(sanitize_return_to("/ok\n"), "/");
        assert_eq!(sanitize_return_to(""), "/");
        assert_eq!(sanitize_return_to("relative"), "/");
    }

    #[test]
    fn pkce_and_random_token_shapes() {
        let verifier = generate_random_token(32).unwrap();
        assert_eq!(verifier.len(), 43);
        let challenge = pkce_challenge_s256(&verifier);
        assert_eq!(challenge.len(), 43);
        assert_ne!(challenge, verifier);
        // RFC 7636 appendix B vector.
        assert_eq!(
            pkce_challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn session_cookie_roundtrip_via_client() {
        let client = OidcClient::default();
        let config = OidcConfig {
            cookie_secret: SecretString::new(SECRET),
            ..OidcConfig::default()
        };
        let session = OidcSession {
            sub: "user-1".to_owned(),
            claims: BTreeMap::from([("email".to_owned(), "a@example.com".to_owned())]),
            groups: vec!["admins".to_owned()],
            exp: now_unix() + 3600,
            iat: now_unix(),
        };
        let value = client.seal_session_cookie(&config, &session).unwrap();
        assert_eq!(
            client.verify_session_cookie(&config, &value).unwrap(),
            session
        );
        assert!(
            client
                .verify_session_cookie(&config, &format!("{value}x"))
                .is_err()
        );
    }

    #[test]
    fn derive_key_rejects_short_and_redacted_secrets() {
        assert!(seal_cookie("short", "vaelway_oidc", "session", b"x").is_err());
        assert!(seal_cookie(REDACTED_SENTINEL, "vaelway_oidc", "session", b"x").is_err());
        assert!(seal_cookie(&"a".repeat(31), "vaelway_oidc", "session", b"x").is_err());
        assert!(seal_cookie(&"a".repeat(32), "vaelway_oidc", "session", b"x").is_ok());
    }

    #[test]
    fn azp_claim_validation_covers_multi_audience_cases() {
        fn claims(aud: Vec<&str>, azp: Option<Value>) -> VerifiedJwtClaims {
            let mut raw = serde_json::Map::new();
            if let Some(v) = azp {
                raw.insert("azp".to_owned(), v);
            }
            VerifiedJwtClaims {
                sub: Some("user-1".to_owned()),
                iss: Some("https://idp.test".to_owned()),
                aud: aud.into_iter().map(ToOwned::to_owned).collect(),
                exp: now_unix() + 600,
                nbf: None,
                iat: None,
                scopes: Vec::new(),
                raw_claims: raw,
            }
        }
        // (a) multi-aud with matching azp accepted; single-aud without azp accepted.
        assert!(
            validate_azp_claim(
                &claims(vec!["api", "other"], Some(Value::String("app".into()))),
                "app"
            )
            .is_ok()
        );
        assert!(validate_azp_claim(&claims(vec!["api"], None), "app").is_ok());
        // (b) multi-aud missing azp rejected.
        assert!(matches!(
            validate_azp_claim(&claims(vec!["api", "other"], None), "app"),
            Err(OidcError::Unauthorized(_))
        ));
        // (c) wrong azp rejected for single and multi-aud.
        assert!(
            validate_azp_claim(
                &claims(vec!["api"], Some(Value::String("evil".into()))),
                "app"
            )
            .is_err()
        );
        assert!(
            validate_azp_claim(
                &claims(vec!["api", "other"], Some(Value::String("evil".into()))),
                "app"
            )
            .is_err()
        );
        assert!(
            validate_azp_claim(&claims(vec!["api"], Some(Value::Number(1.into()))), "app").is_err()
        );
    }

    #[test]
    fn discovery_cache_keyed_by_policy() {
        let cache = OidcDiscoveryCache::new();
        let permissive = OidcConfig {
            issuer: "https://idp.test".to_owned(),
            allow_insecure_http: true,
            allow_private_ips: true,
            ..OidcConfig::default()
        };
        let strict = OidcConfig {
            issuer: "https://idp.test".to_owned(),
            allow_insecure_http: false,
            allow_private_ips: false,
            ..OidcConfig::default()
        };
        let a = cache.entry_for(&permissive);
        let b = cache.entry_for(&strict);
        let c = cache.entry_for(&permissive);
        assert!(
            !Arc::ptr_eq(&a, &b),
            "(issuer,true,true) must not be reused for (issuer,false,false)"
        );
        assert!(Arc::ptr_eq(&a, &c));
    }

    #[test]
    fn cookie_and_query_parsers() {
        assert_eq!(
            parse_cookie_value("a=1; vaelway_oidc_tx=xyz; b=2", "vaelway_oidc_tx").as_deref(),
            Some("xyz")
        );
        assert_eq!(parse_cookie_value("a=1", "missing"), None);
        assert_eq!(
            parse_query_param(Some("code=abc%20d&state=x+y"), "code").as_deref(),
            Some("abc d")
        );
        assert_eq!(
            parse_query_param(Some("code=abc&state=x+y"), "state").as_deref(),
            Some("x y")
        );
        assert_eq!(parse_query_param(None, "code"), None);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "mock IdP plus kid-rotation callback flow"
    )]
    async fn oidc_callback_succeeds_after_kid_rotation() {
        use axum::response::IntoResponse as _;
        use axum::routing::{get, post};
        use ed25519_dalek::{Signer as _, SigningKey};
        use serde_json::json;
        use std::sync::Mutex as StdMutex;

        #[derive(Clone)]
        struct Mock {
            issuer: String,
            key1: SigningKey,
            key2: SigningKey,
            current: Arc<StdMutex<u8>>,
            nonce: Arc<StdMutex<String>>,
        }
        impl Mock {
            fn key(&self) -> (SigningKey, &'static str, Vec<u8>) {
                if *self.current.lock().unwrap() == 1 {
                    (
                        self.key1.clone(),
                        "kid1",
                        self.key1.verifying_key().to_bytes().to_vec(),
                    )
                } else {
                    (
                        self.key2.clone(),
                        "kid2",
                        self.key2.verifying_key().to_bytes().to_vec(),
                    )
                }
            }
            fn jwk(&self) -> Value {
                let (_k, kid, x) = self.key();
                json!({"kty":"OKP","crv":"Ed25519","kid":kid,"alg":"EdDSA","use":"sig","x":URL_SAFE_NO_PAD.encode(x)})
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let mock = Mock {
            issuer: issuer.clone(),
            key1: SigningKey::from_bytes(&[3_u8; 32]),
            key2: SigningKey::from_bytes(&[5_u8; 32]),
            current: Arc::new(StdMutex::new(1)),
            nonce: Arc::new(StdMutex::new(String::new())),
        };
        let app = axum::Router::new()
            .route("/.well-known/openid-configuration", get({
                let m = mock.clone();
                move || { let m = m.clone(); async move { axum::Json(json!({
                    "issuer": m.issuer,
                    "authorization_endpoint": format!("{}/authorize", m.issuer),
                    "token_endpoint": format!("{}/token", m.issuer),
                    "jwks_uri": format!("{}/jwks.json", m.issuer),
                })) } }
            }))
            .route("/jwks.json", get({
                let m = mock.clone();
                move || { let m = m.clone(); async move { axum::Json(json!({"keys":[m.jwk()]})) } }
            }))
            .route("/token", post({
                let m = mock.clone();
                move || { let m = m.clone(); async move {
                    let (key, kid, _x) = m.key();
                    let now = now_unix();
                    let header = URL_SAFE_NO_PAD.encode(json!({"alg":"EdDSA","typ":"JWT","kid":kid}).to_string().as_bytes());
                    let payload = URL_SAFE_NO_PAD.encode(json!({
                        "iss": m.issuer, "aud": ["test-client", "other"], "azp": "test-client",
                        "sub": "user-1", "nonce": m.nonce.lock().unwrap().clone(),
                        "exp": now + 3600, "iat": now,
                    }).to_string().as_bytes());
                    let input = format!("{header}.{payload}");
                    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes());
                    axum::Json(json!({"access_token":"unused","id_token":format!("{input}.{sig}")})).into_response()
                } }
            }));
        let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config = OidcConfig {
            issuer: issuer.clone(),
            client_id: "test-client".to_owned(),
            client_secret: Some(SecretString::new("test-secret")),
            redirect_url: format!("{issuer}/callback"),
            cookie_secret: SecretString::new(SECRET),
            allow_insecure_http: true,
            allow_private_ips: true,
            ..OidcConfig::default()
        };
        let client = OidcClient::new(Arc::new(JwksCache::new(None)));
        for current in [1_u8, 2_u8] {
            *mock.current.lock().unwrap() = current;
            let nonce = format!("nonce-{current}");
            *mock.nonce.lock().unwrap() = nonce.clone();
            let tx = OidcTransaction {
                state: format!("state-{current}"),
                nonce,
                pkce_verifier: "verifier".to_owned(),
                return_to: "/protected".to_owned(),
                exp: now_unix() + 300,
            };
            let tx_value = seal_cookie_bound(
                SECRET,
                &config.cookie_name,
                "tx",
                &config.issuer,
                &config.client_id,
                &serde_json::to_vec(&tx).unwrap(),
            )
            .unwrap();
            let outcome = client
                .complete_callback(&config, &tx_value, "code", &format!("state-{current}"))
                .await
                .unwrap_or_else(|e| {
                    panic!("callback failed after rotation to kid{current}: {e:?}")
                });
            assert_eq!(outcome.session.sub, "user-1");
        }
        handle.abort();
    }
}
