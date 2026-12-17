//! Unified multi-algorithm JWT verification and resilient JWKS fetching.
//!
//! Supports `RS256`, `ES256`, `ES384`, and `EdDSA` with strict
//! algorithm/key-type matching (no `none`, no `HS*`, no cross-family
//! confusion), a single-flight per-URL JWKS cache with `kid`-rotation
//! forced refresh rate limiting, and last-known-good persistence under
//! `<state_dir>/jwks/` so tokens still verify through a JWKS outage.
//! Remote JWKS is fetched through [`crate::http_client::SafeOutboundClient`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Verifier as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

use vaelway_core::config::{JwtAlgorithm, JwtAuthConfig};

use crate::http_client::{BoundedFetchResponse, OutboundPolicy, SafeOutboundClient};

/// Maximum accepted compact JWT size in bytes.
const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Maximum accepted remote JWKS document size in bytes.
const MAX_JWKS_BYTES: usize = 1024 * 1024;

/// Verified JWT claims extracted after signature and claim validation.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VerifiedJwtClaims {
    /// Subject (`sub` claim), when present.
    pub sub: Option<String>,
    /// Issuer (`iss` claim), when present.
    pub iss: Option<String>,
    /// Audiences (`aud` claim as a string or array of strings).
    pub aud: Vec<String>,
    /// Expiration (`exp` claim, Unix seconds). Required by the verifier.
    pub exp: i64,
    /// Not-before (`nbf` claim, Unix seconds), when present.
    pub nbf: Option<i64>,
    /// Issued-at (`iat` claim, Unix seconds), when present.
    pub iat: Option<i64>,
    /// Scopes from the `scope` string and/or `scp` array/string claims.
    pub scopes: Vec<String>,
    /// Every payload claim, for forwarded-claim headers and actor extraction.
    pub raw_claims: Map<String, Value>,
}

impl VerifiedJwtClaims {
    /// Returns the claim `key` as a string (numbers are rendered in decimal),
    /// for `forward_claims_headers` and admin actor/role extraction.
    #[must_use]
    pub fn claim_string(&self, key: &str) -> Option<String> {
        match self.raw_claims.get(key) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        }
    }

    /// Whether the token carries `required_scope`.
    #[must_use]
    pub fn has_scope(&self, required_scope: &str) -> bool {
        self.scopes.iter().any(|s| s == required_scope)
    }
}

/// JWT verification failure, distinguished for HTTP status mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JwtVerifyError {
    /// Token is missing, malformed, forged, expired, or otherwise invalid (`401`).
    Unauthorized(String),
    /// Token is valid but lacks a required scope (`403`).
    Forbidden(String),
    /// Remote JWKS could not be fetched and no cached copy exists (`503`).
    Unavailable(String),
}

impl JwtVerifyError {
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
}

impl fmt::Display for JwtVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(m) | Self::Forbidden(m) | Self::Unavailable(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for JwtVerifyError {}

/// Per-URL JWKS cache state.
#[derive(Debug)]
struct CacheEntry {
    fetch_lock: tokio::sync::Mutex<()>,
    cached: tokio::sync::RwLock<Option<CachedJwks>>,
}

/// Cached JWKS document with refresh bookkeeping.
#[derive(Debug, Clone)]
struct CachedJwks {
    json: Arc<String>,
    parsed: Arc<ParsedJwks>,
    fetched_at: Instant,
    last_forced_refresh: Option<Instant>,
    last_failed_refresh: Option<Instant>,
}

/// Cache key: `(jwks_url, allow_insecure_http, allow_private_ips, custom_ca_pem)`.
/// [`JwtAuthConfig`] carries no custom CA today, so that slot is always `None`.
type CacheKey = (String, bool, bool, Option<PathBuf>);

/// SSRF-safe JWKS cache with single-flight fetches, `kid`-rotation forced
/// refresh rate limiting, and `<state_dir>/jwks/` last-known-good fallback.
#[derive(Debug, Default)]
pub struct JwksCache {
    state_dir: Option<PathBuf>,
    entries: Mutex<BTreeMap<CacheKey, Arc<CacheEntry>>>,
}

impl JwksCache {
    /// Creates a cache, optionally backed by `<state_dir>/jwks/` disk persistence.
    #[must_use]
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        Self {
            state_dir,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns the shared `state_dir`, when disk persistence is enabled.
    #[must_use]
    pub fn state_dir(&self) -> Option<&std::path::Path> {
        self.state_dir.as_deref()
    }

    fn entry_for(&self, config: &JwtAuthConfig, url: &str) -> Arc<CacheEntry> {
        let key: CacheKey = (
            url.to_owned(),
            config.allow_insecure_http,
            config.allow_private_ips,
            None,
        );
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries
            .entry(key)
            .or_insert_with(|| {
                Arc::new(CacheEntry {
                    fetch_lock: tokio::sync::Mutex::new(()),
                    cached: tokio::sync::RwLock::new(None),
                })
            })
            .clone()
    }

    /// Returns the remote JWKS document for `config`'s `jwks_url`, fetching
    /// when absent or stale and falling back to memory then disk
    /// last-known-good copies when the fetch fails.
    ///
    /// # Errors
    /// Returns [`JwtVerifyError::Unavailable`] when no copy exists anywhere.
    pub async fn get_jwks(&self, config: &JwtAuthConfig) -> Result<Arc<String>, JwtVerifyError> {
        let url = config
            .jwks_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| JwtVerifyError::Unavailable("no jwks_url configured".to_owned()))?;
        let entry = self.entry_for(config, url);
        if let Some(cached) = entry.cached.read().await.clone()
            && cached.fetched_at.elapsed() < config.jwks_refresh.as_duration()
        {
            return Ok(cached.json);
        }
        // Failed-refresh cooldown: serve LKG immediately without queueing
        // behind fetch_lock until the minimum refresh interval elapses.
        if let Some(cached) = entry.cached.read().await.clone()
            && cached
                .last_failed_refresh
                .is_some_and(|t| t.elapsed() < config.jwks_min_refresh_interval.as_duration())
        {
            return Ok(cached.json);
        }
        let _guard = entry.fetch_lock.lock().await;
        if let Some(cached) = entry.cached.read().await.clone()
            && (cached.fetched_at.elapsed() < config.jwks_refresh.as_duration()
                || cached
                    .last_failed_refresh
                    .is_some_and(|t| t.elapsed() < config.jwks_min_refresh_interval.as_duration()))
        {
            return Ok(cached.json);
        }
        match fetch_remote_jwks(config, url).await {
            Ok(json) => {
                let last_forced = entry
                    .cached
                    .read()
                    .await
                    .as_ref()
                    .and_then(|c| c.last_forced_refresh);
                self.persist_disk(url, &json);
                let json = Arc::new(json);
                *entry.cached.write().await = Some(CachedJwks {
                    json: json.clone(),
                    parsed: Arc::new(ParsedJwks::parse(&json)),
                    fetched_at: Instant::now(),
                    last_forced_refresh: last_forced,
                    last_failed_refresh: None,
                });
                Ok(json)
            }
            Err(err) => {
                if let Some(mut cached) = entry.cached.read().await.clone() {
                    cached.last_failed_refresh = Some(Instant::now());
                    let json = cached.json.clone();
                    *entry.cached.write().await = Some(cached);
                    return Ok(json);
                }
                if let Some(disk) = self.load_disk(url) {
                    *entry.cached.write().await = Some(CachedJwks {
                        json: disk.clone(),
                        parsed: Arc::new(ParsedJwks::parse(&disk)),
                        fetched_at: Instant::now()
                            .checked_sub(config.jwks_refresh.as_duration())
                            .unwrap_or_else(Instant::now),
                        last_forced_refresh: None,
                        last_failed_refresh: Some(Instant::now()),
                    });
                    return Ok(disk);
                }
                Err(err)
            }
        }
    }

    /// Forces one JWKS refresh after an unknown `kid`, rate-limited by
    /// `config.jwks_min_refresh_interval`. Concurrent callers coalesce onto
    /// the per-URL single-flight lock and re-check the cache before fetching.
    /// Returns the (possibly unchanged) cached document, or `None` when the
    /// rate limit forbids a fetch and nothing is cached.
    pub async fn refresh_for_kid(&self, config: &JwtAuthConfig, kid: &str) -> Option<Arc<String>> {
        let url = config.jwks_url.as_deref()?.trim();
        if url.is_empty() {
            return None;
        }
        let entry = self.entry_for(config, url);
        let _guard = entry.fetch_lock.lock().await;
        {
            let cached = entry.cached.read().await;
            if let Some(c) = cached.as_ref() {
                let doc: Arc<String> = c.json.clone();
                if c.parsed.contains_kid(kid) {
                    return Some(doc);
                }
                if c.last_forced_refresh
                    .is_some_and(|t| t.elapsed() < config.jwks_min_refresh_interval.as_duration())
                {
                    return None;
                }
            }
        }
        let now = Instant::now();
        match fetch_remote_jwks(config, url).await {
            Ok(json) => {
                self.persist_disk(url, &json);
                let json = Arc::new(json);
                *entry.cached.write().await = Some(CachedJwks {
                    json: json.clone(),
                    parsed: Arc::new(ParsedJwks::parse(&json)),
                    fetched_at: now,
                    last_forced_refresh: Some(now),
                    last_failed_refresh: None,
                });
                Some(json)
            }
            Err(err) => {
                tracing::warn!(error = %err, "forced JWKS refresh failed; keeping cached copy");
                let mut cached = entry.cached.write().await;
                if let Some(c) = cached.as_mut() {
                    c.last_forced_refresh = Some(now);
                    c.last_failed_refresh = Some(now);
                    return Some(c.json.clone());
                }
                if let Some(disk) = self.load_disk(url) {
                    *cached = Some(CachedJwks {
                        json: disk.clone(),
                        parsed: Arc::new(ParsedJwks::parse(&disk)),
                        fetched_at: now
                            .checked_sub(config.jwks_refresh.as_duration())
                            .unwrap_or(now),
                        last_forced_refresh: Some(now),
                        last_failed_refresh: Some(now),
                    });
                    return Some(disk);
                }
                None
            }
        }
    }

    /// Returns the pre-parsed JWKS for `config`'s `jwks_url` (zero per-request JSON parsing).
    ///
    /// # Errors
    /// Same as [`Self::get_jwks`].
    pub async fn get_parsed_jwks(
        &self,
        config: &JwtAuthConfig,
    ) -> Result<Arc<ParsedJwks>, JwtVerifyError> {
        let _ = self.get_jwks(config).await?;
        let url = config.jwks_url.as_deref().unwrap_or_default();
        let entry = self.entry_for(config, url);
        entry
            .cached
            .read()
            .await
            .as_ref()
            .map(|c| c.parsed.clone())
            .ok_or_else(|| JwtVerifyError::Unavailable("no cached JWKS".to_owned()))
    }

    /// Like [`Self::refresh_for_kid`] but returns the pre-parsed JWKS.
    pub async fn refresh_parsed_for_kid(
        &self,
        config: &JwtAuthConfig,
        kid: &str,
    ) -> Option<Arc<ParsedJwks>> {
        let _ = self.refresh_for_kid(config, kid).await?;
        let url = config.jwks_url.as_deref()?.trim();
        if url.is_empty() {
            return None;
        }
        let entry = self.entry_for(config, url);
        entry.cached.read().await.as_ref().map(|c| c.parsed.clone())
    }

    fn disk_path(&self, url: &str) -> Option<PathBuf> {
        self.state_dir.as_ref().map(|dir| {
            dir.join("jwks")
                .join(format!("{}.json", sha256_hex(url.as_bytes())))
        })
    }

    /// Atomically persists a validated JWKS document (`0600` on Unix).
    /// Failures are logged without the URL or document and never fail verification.
    fn persist_disk(&self, url: &str, json: &str) {
        let Some(path) = self.disk_path(url) else {
            return;
        };
        let result = (|| -> std::io::Result<()> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp_name = format!(
                "{}.tmp-{}-{}",
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("jwks.json"),
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let tmp = path.with_file_name(tmp_name);
            let write_result = (|| {
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options.open(&tmp)?;
                std::io::Write::write_all(&mut file, json.as_bytes())?;
                file.sync_all()
            })();
            if let Err(err) = write_result {
                let _ = std::fs::remove_file(&tmp);
                return Err(err);
            }
            std::fs::rename(&tmp, &path)
        })();
        if let Err(err) = result {
            tracing::warn!(%err, "failed to persist JWKS last-known-good copy");
        }
    }

    fn load_disk(&self, url: &str) -> Option<Arc<String>> {
        let path = self.disk_path(url)?;
        let text = std::fs::read_to_string(path).ok()?;
        validate_jwks_document(&text).ok()?;
        Some(Arc::new(text))
    }
}

/// Fetches and shape-validates a remote JWKS document under SSRF policy.
async fn fetch_remote_jwks(config: &JwtAuthConfig, url: &str) -> Result<String, JwtVerifyError> {
    let policy = OutboundPolicy {
        allow_insecure_http: config.allow_insecure_http,
        allow_private_ips: config.allow_private_ips,
        allow_link_local: false,
        connect_timeout: std::time::Duration::from_secs(3),
        request_timeout: std::time::Duration::from_secs(5),
        max_response_bytes: MAX_JWKS_BYTES as u64,
        custom_ca_pem: None,
    };
    let client = SafeOutboundClient::build(policy)
        .map_err(|_| JwtVerifyError::Unavailable("JWKS fetch client unavailable".to_owned()))?;
    let response = client
        .get_bounded(url, &BTreeMap::new(), None, None)
        .await
        .map_err(|_| JwtVerifyError::Unavailable("JWKS fetch failed".to_owned()))?;
    let body = match response {
        BoundedFetchResponse::Modified { body, .. } => body,
        BoundedFetchResponse::NotModified { .. } => {
            return Err(JwtVerifyError::Unavailable(
                "JWKS fetch returned 304 without a cached copy".to_owned(),
            ));
        }
    };
    let text = String::from_utf8(body)
        .map_err(|_| JwtVerifyError::Unavailable("JWKS document is not UTF-8".to_owned()))?;
    validate_jwks_document(&text)
        .map_err(|()| JwtVerifyError::Unavailable("JWKS document is invalid".to_owned()))?;
    Ok(text)
}

/// Validates that `text` is a JSON object carrying a `keys` array.
fn validate_jwks_document(text: &str) -> Result<(), ()> {
    let value: Value = serde_json::from_str(text).map_err(|_| ())?;
    match value.get("keys") {
        Some(Value::Array(_)) => Ok(()),
        _ => Err(()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Pre-decoded JWKS with already-constructed verifying keys.
///
/// Parsing a JWKS once into this type removes all per-request JWKS JSON
/// parsing and RSA/EC/Ed25519 key reconstruction from the hot path.
#[derive(Clone, Debug, Default)]
pub struct ParsedJwks {
    keys: Vec<CompiledJwk>,
}

#[derive(Clone, Debug)]
struct CompiledJwk {
    kid: Option<String>,
    alg: Option<String>,
    usable: bool,
    material: CompiledKey,
}

#[derive(Clone, Debug)]
enum CompiledKey {
    Ed(ed25519_dalek::VerifyingKey),
    Es256(p256::ecdsa::VerifyingKey),
    Es384(p384::ecdsa::VerifyingKey),
    Rs(rsa::PublicKey),
    Invalid,
}

impl ParsedJwks {
    /// Parses `json` once, constructing all usable verifying keys eagerly.
    #[must_use]
    pub fn parse(json: &str) -> Self {
        let Ok(value) = serde_json::from_str::<Value>(json) else {
            return Self { keys: Vec::new() };
        };
        let Some(keys) = value.get("keys").and_then(Value::as_array) else {
            return Self { keys: Vec::new() };
        };
        Self {
            keys: keys.iter().map(compile_jwk).collect(),
        }
    }

    /// Number of keys in this JWKS.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether this JWKS contains no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Whether any key carries exactly this `kid`.
    #[must_use]
    pub fn contains_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    }
}

fn compile_jwk(key: &Value) -> CompiledJwk {
    let usable = key_usable_base(key);
    let kid = key.get("kid").and_then(Value::as_str).map(str::to_owned);
    let alg = key.get("alg").and_then(Value::as_str).map(str::to_owned);
    let kty = key.get("kty").and_then(Value::as_str);
    let material = match kty {
        Some("OKP") if key.get("crv").and_then(Value::as_str) == Some("Ed25519") => {
            match jwk_bytes(key, "x")
                .and_then(|x| <[u8; 32]>::try_from(x.as_slice()).ok())
                .and_then(|x| ed25519_dalek::VerifyingKey::from_bytes(&x).ok())
            {
                Some(vk) => CompiledKey::Ed(vk),
                None => CompiledKey::Invalid,
            }
        }
        Some("EC") if key.get("crv").and_then(Value::as_str) == Some("P-256") => {
            let built = (|| {
                let x = jwk_bytes(key, "x")?;
                let y = jwk_bytes(key, "y")?;
                if x.len() != 32 || y.len() != 32 {
                    return None;
                }
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()
            })();
            built.map_or(CompiledKey::Invalid, CompiledKey::Es256)
        }
        Some("EC") if key.get("crv").and_then(Value::as_str) == Some("P-384") => {
            let built = (|| {
                let x = jwk_bytes(key, "x")?;
                let y = jwk_bytes(key, "y")?;
                if x.len() != 48 || y.len() != 48 {
                    return None;
                }
                let mut point = Vec::with_capacity(97);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                p384::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()
            })();
            built.map_or(CompiledKey::Invalid, CompiledKey::Es384)
        }
        Some("RSA") => {
            let built = (|| {
                let n_bytes = jwk_bytes(key, "n")?;
                let e_bytes = jwk_bytes(key, "e")?;
                if !(2048..=8192).contains(&modulus_bits(&n_bytes)) {
                    return None;
                }
                let e_value = exponent_value(&e_bytes)?;
                if e_value < 3 || e_value % 2 == 0 {
                    return None;
                }
                let n = rsa::BoxedUint::from_be_slice_vartime(&n_bytes);
                let e = rsa::BoxedUint::from_be_slice_vartime(&e_bytes);
                rsa::PublicKey::new_with_size_limits(n, e, 2048..=8192).ok()
            })();
            built.map_or(CompiledKey::Invalid, CompiledKey::Rs)
        }
        _ => CompiledKey::Invalid,
    };
    CompiledJwk {
        kid,
        alg,
        usable,
        material,
    }
}

/// `use`/`key_ops` gate (independent of the token `alg`, unlike the JWK `alg` pin).
fn key_usable_base(key: &Value) -> bool {
    if let Some(use_value) = key.get("use")
        && use_value.as_str() != Some("sig")
    {
        return false;
    }
    if let Some(ops) = key.get("key_ops") {
        let Some(ops) = ops.as_array() else {
            return false;
        };
        if !ops.iter().any(|op| op.as_str() == Some("verify")) {
            return false;
        }
    }
    true
}

/// Parsed compact-serialization header.
struct ParsedHeader {
    alg: JwtAlgorithm,
    kid: Option<String>,
    signing_input: String,
    payload_b64: String,
    signature_b64: String,
}

/// Internal verification outcome; `UnknownKid` triggers the refresh path.
enum CoreError {
    Known(JwtVerifyError),
    UnknownKid,
}

impl From<JwtVerifyError> for CoreError {
    fn from(err: JwtVerifyError) -> Self {
        Self::Known(err)
    }
}

/// Stateless JWT verifier over inline and/or remote JWKS material supplied
/// by a shared [`JwksCache`].
#[derive(Clone, Debug)]
pub struct JwtVerifier {
    config: Arc<JwtAuthConfig>,
    cache: Arc<JwksCache>,
    inline_parsed: Option<Arc<ParsedJwks>>,
}

impl JwtVerifier {
    /// Creates a verifier for `config` backed by `cache`.
    #[must_use]
    pub fn new(config: JwtAuthConfig, cache: Arc<JwksCache>) -> Self {
        Self::new_arc(Arc::new(config), cache)
    }

    /// Creates a verifier sharing an already-allocated configuration (hot path: no config clone).
    #[must_use]
    pub fn new_arc(config: Arc<JwtAuthConfig>, cache: Arc<JwksCache>) -> Self {
        let inline_parsed = config
            .jwks_json
            .as_deref()
            .filter(|j| !j.trim().is_empty())
            .map(|j| Arc::new(ParsedJwks::parse(j)));
        Self {
            config,
            cache,
            inline_parsed,
        }
    }

    /// The pre-parsed inline JWKS, when `jwks_json` is configured.
    #[must_use]
    pub fn inline_parsed_jwks(&self) -> Option<&Arc<ParsedJwks>> {
        self.inline_parsed.as_ref()
    }

    /// Returns the verifier configuration.
    #[must_use]
    pub fn config(&self) -> &JwtAuthConfig {
        &self.config
    }

    /// Returns the shared JWKS cache.
    #[must_use]
    pub fn cache(&self) -> &Arc<JwksCache> {
        &self.cache
    }

    /// Verifies `token` against the inline JWKS (when configured) and/or the
    /// remote JWKS at `jwks_url`, applying issuer, audience, scope, and
    /// temporal claim checks from the configuration.
    ///
    /// # Errors
    /// Returns [`JwtVerifyError::Unauthorized`] for invalid tokens,
    /// [`JwtVerifyError::Forbidden`] when a required scope is missing, and
    /// [`JwtVerifyError::Unavailable`] when remote JWKS cannot be fetched and
    /// no cached copy exists.
    pub async fn verify(&self, token: &str) -> Result<VerifiedJwtClaims, JwtVerifyError> {
        self.verify_with_nonce(token, None).await
    }

    /// Like [`Self::verify`] but additionally requires the `nonce` claim to
    /// equal `expected_nonce` in constant time (OIDC ID tokens). Goes through
    /// the shared [`JwksCache`], including `kid`-rotation forced refresh.
    ///
    /// # Errors
    /// Same taxonomy as [`Self::verify`].
    pub async fn verify_with_nonce(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<VerifiedJwtClaims, JwtVerifyError> {
        let header = parse_header(token)?;
        if !self.config.allowed_algorithms.contains(&header.alg) {
            return Err(JwtVerifyError::unauthorized("algorithm not allowed"));
        }
        let mut docs: Vec<&ParsedJwks> = Vec::new();
        if let Some(parsed) = &self.inline_parsed {
            docs.push(parsed.as_ref());
        }
        // Keep owned Arcs alive for the duration of this call.
        let mut owned: Vec<Arc<ParsedJwks>> = Vec::new();
        let mut remote_error: Option<JwtVerifyError> = None;
        if self
            .config
            .jwks_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
        {
            match self.cache.get_parsed_jwks(&self.config).await {
                Ok(parsed) => owned.push(parsed),
                Err(err) => {
                    if docs.is_empty() && owned.is_empty() {
                        return Err(err);
                    }
                    remote_error = Some(err);
                }
            }
        }
        for parsed in &owned {
            docs.push(parsed.as_ref());
        }
        match verify_with_parsed_header(&header, &self.config, &docs, expected_nonce) {
            Ok(claims) => Ok(claims),
            Err(CoreError::Known(err)) => Err(err),
            Err(CoreError::UnknownKid) => {
                if let Some(kid) = header.kid.as_deref()
                    && let Some(fresh) = self.cache.refresh_parsed_for_kid(&self.config, kid).await
                {
                    let mut refreshed = docs.clone();
                    refreshed.push(fresh.as_ref());
                    return verify_with_parsed_header(
                        &header,
                        &self.config,
                        &refreshed,
                        expected_nonce,
                    )
                    .map_err(|err| match err {
                        CoreError::Known(e) => e,
                        CoreError::UnknownKid => {
                            JwtVerifyError::unauthorized("unknown signing key")
                        }
                    });
                }
                if let Some(err) = remote_error {
                    return Err(err);
                }
                Err(JwtVerifyError::unauthorized("unknown signing key"))
            }
        }
    }

    /// Verifies `token` against exactly `jwks_json`, with an optional expected
    /// `nonce` claim (for OIDC ID-token verification in `WU-3.2`).
    ///
    /// # Errors
    /// Returns the same error taxonomy as [`Self::verify`]; an unknown `kid`
    /// is [`JwtVerifyError::Unauthorized`] because no refresh source exists.
    pub fn verify_with_jwks_json(
        &self,
        token: &str,
        jwks_json: &str,
        expected_nonce: Option<&str>,
    ) -> Result<VerifiedJwtClaims, JwtVerifyError> {
        self.verify_with_parsed_jwks(token, &ParsedJwks::parse(jwks_json), expected_nonce)
    }

    /// Verifies `token` against a pre-parsed JWKS (zero JWKS JSON parsing / key reconstruction).
    ///
    /// # Errors
    /// Same taxonomy as [`Self::verify`].
    pub fn verify_with_parsed_jwks(
        &self,
        token: &str,
        parsed: &ParsedJwks,
        expected_nonce: Option<&str>,
    ) -> Result<VerifiedJwtClaims, JwtVerifyError> {
        let header = parse_header(token)?;
        if !self.config.allowed_algorithms.contains(&header.alg) {
            return Err(JwtVerifyError::unauthorized("algorithm not allowed"));
        }
        verify_with_parsed_header(&header, &self.config, &[parsed], expected_nonce).map_err(|err| {
            match err {
                CoreError::Known(e) => e,
                CoreError::UnknownKid => JwtVerifyError::unauthorized("unknown signing key"),
            }
        })
    }
}

/// Parses and structurally validates the JOSE header: exactly three segments,
/// bounded size, canonical asymmetric `alg`, and no `crit` extensions.
fn parse_header(token: &str) -> Result<ParsedHeader, JwtVerifyError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return Err(JwtVerifyError::unauthorized("token size out of bounds"));
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtVerifyError::unauthorized("malformed token"));
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || signature_b64.is_empty()
    {
        return Err(JwtVerifyError::unauthorized("malformed token"));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64.as_bytes())
        .map_err(|_| JwtVerifyError::unauthorized("invalid header encoding"))?;
    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| JwtVerifyError::unauthorized("invalid header JSON"))?;
    let header = header
        .as_object()
        .ok_or_else(|| JwtVerifyError::unauthorized("header is not a JSON object"))?;
    // Reject `crit` extensions outright (any non-empty or malformed value).
    if let Some(crit) = header.get("crit") {
        let rejected = match crit {
            Value::Array(items) => !items.is_empty(),
            _ => true,
        };
        if rejected {
            return Err(JwtVerifyError::unauthorized("crit header not supported"));
        }
    }
    let alg_name = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| JwtVerifyError::unauthorized("missing alg"))?;
    if alg_name.eq_ignore_ascii_case("none") || alg_name.to_ascii_uppercase().starts_with("HS") {
        return Err(JwtVerifyError::unauthorized("algorithm not allowed"));
    }
    let alg = JwtAlgorithm::from_name(alg_name)
        .ok_or_else(|| JwtVerifyError::unauthorized("unknown algorithm"))?;
    let kid = match header.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(JwtVerifyError::unauthorized("kid is not a string")),
    };
    Ok(ParsedHeader {
        alg,
        kid,
        signing_input: format!("{header_b64}.{payload_b64}"),
        payload_b64: payload_b64.to_owned(),
        signature_b64: signature_b64.to_owned(),
    })
}

/// Core verification over pre-parsed JWKS documents (header already parsed once by caller).
fn verify_with_parsed_header(
    header: &ParsedHeader,
    config: &JwtAuthConfig,
    docs: &[&ParsedJwks],
    expected_nonce: Option<&str>,
) -> Result<VerifiedJwtClaims, CoreError> {
    if !config.allowed_algorithms.contains(&header.alg) {
        return Err(JwtVerifyError::unauthorized("algorithm not allowed").into());
    }
    let signature = URL_SAFE_NO_PAD
        .decode(header.signature_b64.as_bytes())
        .map_err(|_| JwtVerifyError::unauthorized("invalid signature encoding"))?;
    let mut any_kid_match = false;
    let mut verified = false;
    for doc in docs {
        for key in &doc.keys {
            if !key.usable {
                continue;
            }
            if let Some(jwk_alg) = key.alg.as_deref()
                && jwk_alg != header.alg.as_str()
            {
                continue;
            }
            if let Some(kid) = header.kid.as_deref() {
                if key.kid.as_deref() != Some(kid) {
                    continue;
                }
                any_kid_match = true;
            }
            if verify_compiled_signature(header.alg, key, &header.signing_input, &signature) {
                verified = true;
                break;
            }
        }
        if verified {
            break;
        }
    }
    if !verified {
        if header.kid.is_some() && !any_kid_match {
            return Err(CoreError::UnknownKid);
        }
        return Err(JwtVerifyError::unauthorized("signature verification failed").into());
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(header.payload_b64.as_bytes())
        .map_err(|_| JwtVerifyError::unauthorized("invalid payload encoding"))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| JwtVerifyError::unauthorized("invalid payload JSON"))?;
    let claims = payload
        .as_object()
        .ok_or_else(|| JwtVerifyError::unauthorized("payload is not a JSON object"))?
        .clone();
    validate_and_build_claims(&claims, config, expected_nonce)
}

fn verify_compiled_signature(
    alg: JwtAlgorithm,
    key: &CompiledJwk,
    signing_input: &str,
    signature: &[u8],
) -> bool {
    match (alg, &key.material) {
        (JwtAlgorithm::EdDsa, CompiledKey::Ed(vk)) => {
            let Ok(sig64) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            vk.verify(
                signing_input.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&sig64),
            )
            .is_ok()
        }
        (JwtAlgorithm::Es256, CompiledKey::Es256(vk)) => {
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            vk.verify(signing_input.as_bytes(), &sig).is_ok()
        }
        (JwtAlgorithm::Es384, CompiledKey::Es384(vk)) => {
            let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            vk.verify(signing_input.as_bytes(), &sig).is_ok()
        }
        (JwtAlgorithm::Rs256, CompiledKey::Rs(pub_key)) => pub_key
            .pkcs1v15_verify::<Sha256>(signing_input.as_bytes(), signature)
            .is_ok(),
        _ => false,
    }
}

/// Decodes a base64url JWK string parameter.
fn jwk_bytes(key: &Value, name: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(key.get(name)?.as_str()?.as_bytes())
        .ok()
}

/// Bit length of a big-endian unsigned integer encoding.
fn modulus_bits(bytes: &[u8]) -> usize {
    let Some(first) = bytes.iter().position(|b| *b != 0) else {
        return 0;
    };
    let leading = bytes[first].leading_zeros() as usize;
    (bytes.len() - first - 1) * 8 + (8 - leading)
}

/// Decodes a trimmed big-endian exponent; rejects encodings over 64 bits.
fn exponent_value(bytes: &[u8]) -> Option<u64> {
    let trimmed = bytes
        .iter()
        .skip_while(|b| **b == 0)
        .copied()
        .collect::<Vec<u8>>();
    if trimmed.len() > 8 {
        return None;
    }
    let mut value: u64 = 0;
    for byte in trimmed {
        value = (value << 8) | u64::from(byte);
    }
    Some(value)
}

/// Extracts an integral claim value; malformed values are rejected.
#[allow(clippy::cast_precision_loss)]
fn numeric_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, JwtVerifyError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(v) = n.as_i64() {
                Ok(Some(v))
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && f >= i64::MIN as f64
                && f <= i64::MAX as f64
            {
                #[allow(clippy::cast_possible_truncation)]
                Ok(Some(f as i64))
            } else {
                Err(JwtVerifyError::unauthorized("numeric claim malformed"))
            }
        }
        Some(_) => Err(JwtVerifyError::unauthorized("numeric claim malformed")),
    }
}

/// Validates temporal/issuer/audience/scope/nonce claims and builds the result.
fn validate_and_build_claims(
    claims: &Map<String, Value>,
    config: &JwtAuthConfig,
    expected_nonce: Option<&str>,
) -> Result<VerifiedJwtClaims, CoreError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .min(u64::try_from(i64::MAX).unwrap_or(u64::MAX));
    #[allow(clippy::cast_possible_wrap)]
    let now = now as i64;
    let skew = i64::try_from(config.clock_skew.as_duration().as_secs()).unwrap_or(i64::MAX);
    let exp = numeric_claim(claims, "exp")
        .map_err(CoreError::Known)?
        .ok_or_else(|| JwtVerifyError::unauthorized("missing exp"))?;
    if exp.saturating_add(skew) <= now {
        return Err(JwtVerifyError::unauthorized("token expired").into());
    }
    let nbf = numeric_claim(claims, "nbf").map_err(CoreError::Known)?;
    if nbf.is_some_and(|v| v.saturating_sub(skew) > now) {
        return Err(JwtVerifyError::unauthorized("token not yet valid").into());
    }
    let iat = numeric_claim(claims, "iat").map_err(CoreError::Known)?;
    if iat.is_some_and(|v| v > now.saturating_add(skew)) {
        return Err(JwtVerifyError::unauthorized("token issued in the future").into());
    }
    let iss = claims.get("iss").and_then(Value::as_str).map(str::to_owned);
    if let Some(expected) = config.issuer.as_deref()
        && iss.as_deref() != Some(expected)
    {
        return Err(JwtVerifyError::unauthorized("issuer mismatch").into());
    }
    let aud = match claims.get("aud") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    if let Some(expected) = config.audience.as_deref()
        && !aud.iter().any(|a| a == expected)
    {
        return Err(JwtVerifyError::unauthorized("audience mismatch").into());
    }
    if let Some(expected) = expected_nonce {
        let actual = claims
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
            return Err(JwtVerifyError::unauthorized("nonce mismatch").into());
        }
    }
    let mut scopes: Vec<String> = Vec::new();
    let mut push_scopes = |values: Vec<String>| {
        for value in values {
            if !scopes.contains(&value) {
                scopes.push(value);
            }
        }
    };
    if let Some(scope) = claims.get("scope").and_then(Value::as_str) {
        push_scopes(scope.split_whitespace().map(str::to_owned).collect());
    }
    match claims.get("scp") {
        Some(Value::String(s)) => push_scopes(s.split_whitespace().map(str::to_owned).collect()),
        Some(Value::Array(items)) => push_scopes(
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        ),
        _ => {}
    }
    for required in &config.required_scopes {
        if !scopes.iter().any(|s| s == required) {
            return Err(JwtVerifyError::Forbidden(format!(
                "token is missing required scope '{required}'"
            ))
            .into());
        }
    }
    Ok(VerifiedJwtClaims {
        sub: claims.get("sub").and_then(Value::as_str).map(str::to_owned),
        iss,
        aud,
        exp,
        nbf,
        iat,
        scopes,
        raw_claims: claims.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use rsa::traits::PublicKeyParts as _;
    use serde_json::{Value, json};
    use sha2::Sha256;

    use super::*;

    fn now_secs() -> i64 {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        i64::try_from(secs).unwrap_or(i64::MAX)
    }

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    fn base_claims() -> Value {
        let now = now_secs();
        json!({
            "iss": "https://idp.test",
            "sub": "user-1",
            "aud": "api",
            "exp": now + 600,
            "iat": now,
            "scope": "read write"
        })
    }

    fn token_with(header: &Value, claims: &Value, sign: impl Fn(&str) -> Vec<u8>) -> String {
        let header_b64 = b64(serde_json::to_vec(header).unwrap().as_slice());
        let payload_b64 = b64(serde_json::to_vec(claims).unwrap().as_slice());
        let input = format!("{header_b64}.{payload_b64}");
        format!("{input}.{}", b64(&sign(&input)))
    }

    #[allow(
        clippy::needless_pass_by_value,
        reason = "test helper owns the document"
    )]
    fn inline_config(jwks: Value) -> JwtAuthConfig {
        JwtAuthConfig {
            jwks_json: Some(jwks.to_string()),
            issuer: Some("https://idp.test".to_owned()),
            audience: Some("api".to_owned()),
            required_scopes: vec!["read".to_owned()],
            ..JwtAuthConfig::default()
        }
    }

    fn ed_key() -> (EdSigningKey, Value) {
        let key = EdSigningKey::from_bytes(&[9u8; 32]);
        let jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "ed1", "alg": "EdDSA",
            "x": b64(&key.verifying_key().to_bytes())
        });
        (key, jwk)
    }

    fn es256_key() -> (p256::ecdsa::SigningKey, Value) {
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "kid": "ec1", "alg": "ES256",
            "x": b64(&bytes[1..33]), "y": b64(&bytes[33..65])
        });
        (key, jwk)
    }

    fn es384_key() -> (p384::ecdsa::SigningKey, Value) {
        let key = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
        let pt = key.verifying_key().to_sec1_point(false);
        let bytes = pt.as_bytes();
        let jwk = json!({
            "kty": "EC", "crv": "P-384", "kid": "ec384", "alg": "ES384",
            "x": b64(&bytes[1..49]), "y": b64(&bytes[49..97])
        });
        (key, jwk)
    }

    fn es256_sign(key: &p256::ecdsa::SigningKey, input: &str) -> Vec<u8> {
        <p256::ecdsa::SigningKey as p256::ecdsa::signature::Signer<p256::ecdsa::Signature>>::sign(
            key,
            input.as_bytes(),
        )
        .to_bytes()
        .to_vec()
    }

    fn es384_sign(key: &p384::ecdsa::SigningKey, input: &str) -> Vec<u8> {
        <p384::ecdsa::SigningKey as p384::ecdsa::signature::Signer<p384::ecdsa::Signature>>::sign(
            key,
            input.as_bytes(),
        )
        .to_bytes()
        .to_vec()
    }

    async fn rsa_key(bits: usize, kid: &str) -> (rsa::pkcs1v15::SigningKey<Sha256>, Value) {
        let kid = kid.to_owned();
        tokio::task::spawn_blocking(move || {
            let kid = kid.as_str();
            let private = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).unwrap();
            let pub_key = rsa::PublicKey::from(private.clone());
            let jwk = json!({
                "kty": "RSA", "kid": kid, "alg": "RS256",
                "n": b64(&pub_key.n().to_be_bytes_trimmed_vartime()),
                "e": b64(&pub_key.e().to_be_bytes_trimmed_vartime())
            });
            (rsa::pkcs1v15::SigningKey::<Sha256>::new(private), jwk)
        })
        .await
        .unwrap()
    }

    fn rsa_sign(key: &rsa::pkcs1v15::SigningKey<Sha256>, input: &str) -> Vec<u8> {
        use rsa::signature::{SignatureEncoding as _, Signer as _};
        key.sign(input.as_bytes()).to_vec()
    }

    fn verifier(config: JwtAuthConfig) -> JwtVerifier {
        JwtVerifier::new(config, Arc::new(JwksCache::new(None)))
    }

    #[tokio::test]
    async fn verifies_eddsa_and_es256_and_es384_inline() {
        let (ed, ed_jwk) = ed_key();
        let token = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1"}),
            &base_claims(),
            |input| ed.sign(input.as_bytes()).to_bytes().to_vec(),
        );
        let claims = verifier(inline_config(json!({"keys": [ed_jwk]})))
            .verify(&token)
            .await
            .unwrap();
        assert_eq!(claims.sub.as_deref(), Some("user-1"));
        assert!(claims.has_scope("read"));
        assert_eq!(claims.claim_string("sub").as_deref(), Some("user-1"));

        let (es256, es256_jwk) = es256_key();
        let token = token_with(
            &json!({"alg": "ES256", "kid": "ec1"}),
            &base_claims(),
            |input| es256_sign(&es256, input),
        );
        verifier(inline_config(json!({"keys": [es256_jwk]})))
            .verify(&token)
            .await
            .unwrap();

        let (es384, es384_jwk) = es384_key();
        let token = token_with(
            &json!({"alg": "ES384", "kid": "ec384"}),
            &base_claims(),
            |input| es384_sign(&es384, input),
        );
        verifier(inline_config(json!({"keys": [es384_jwk]})))
            .verify(&token)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn verifies_rs256_and_rejects_weak_1024_bit_rsa() {
        let (signer, jwk) = rsa_key(2048, "rsa1").await;
        let token = token_with(
            &json!({"alg": "RS256", "kid": "rsa1"}),
            &base_claims(),
            |input| rsa_sign(&signer, input),
        );
        verifier(inline_config(json!({"keys": [jwk]})))
            .verify(&token)
            .await
            .unwrap();

        let (weak_signer, weak_jwk) = rsa_key(1024, "weak").await;
        let token = token_with(
            &json!({"alg": "RS256", "kid": "weak"}),
            &base_claims(),
            |input| rsa_sign(&weak_signer, input),
        );
        let err = verifier(inline_config(json!({"keys": [weak_jwk]})))
            .verify(&token)
            .await
            .unwrap_err();
        assert!(matches!(err, JwtVerifyError::Unauthorized(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_none_hs_crit_confusion_and_disallowed_alg() {
        let (ed, ed_jwk) = ed_key();
        let config = inline_config(json!({"keys": [ed_jwk]}));
        let v = verifier(config);
        let payload = b64(serde_json::to_vec(&base_claims()).unwrap().as_slice());

        for header in [
            json!({"alg": "none", "kid": "ed1"}),
            json!({"alg": "HS256", "kid": "ed1"}),
            json!({"alg": "EdDSA", "kid": "ed1", "typ": "JWT", "crit": ["exp"]}),
        ] {
            let header_b64 = b64(serde_json::to_vec(&header).unwrap().as_slice());
            let token = format!("{header_b64}.{payload}.AA");
            let err = v.verify(&token).await.unwrap_err();
            assert!(
                matches!(err, JwtVerifyError::Unauthorized(_)),
                "{header}: {err:?}"
            );
        }

        // crit with a genuinely valid EdDSA signature is still rejected.
        let crit_token = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1", "crit": ["x-policy"]}),
            &base_claims(),
            |input| ed.sign(input.as_bytes()).to_bytes().to_vec(),
        );
        assert!(matches!(
            v.verify(&crit_token).await.unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));

        // RS256 token whose kid resolves only to an EC key: confusion rejected.
        let (_es256, es256_jwk) = es256_key();
        let (signer, _rsa_jwk) = rsa_key(2048, "rsa1").await;
        let confused_jwk = {
            let mut j = es256_jwk.clone();
            j["kid"] = json!("rsa1");
            j["alg"] = json!("RS256");
            j
        };
        let token = token_with(
            &json!({"alg": "RS256", "kid": "rsa1"}),
            &base_claims(),
            |input| rsa_sign(&signer, input),
        );
        let err = verifier(inline_config(json!({"keys": [confused_jwk]})))
            .verify(&token)
            .await
            .unwrap_err();
        assert!(matches!(err, JwtVerifyError::Unauthorized(_)), "{err:?}");

        // Algorithm outside allowed_algorithms is rejected.
        let (signer2, rsa_jwk) = rsa_key(2048, "rsa2").await;
        let token = token_with(
            &json!({"alg": "RS256", "kid": "rsa2"}),
            &base_claims(),
            |input| rsa_sign(&signer2, input),
        );
        let mut restricted = inline_config(json!({"keys": [rsa_jwk]}));
        restricted.allowed_algorithms = vec![JwtAlgorithm::EdDsa];
        let err = verifier(restricted).verify(&token).await.unwrap_err();
        assert!(matches!(err, JwtVerifyError::Unauthorized(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_expired_future_nbf_wrong_iss_aud_and_scope() {
        let (ed, ed_jwk) = ed_key();
        let v = verifier(inline_config(json!({"keys": [ed_jwk]})));
        let sign = |claims: &Value| {
            token_with(&json!({"alg": "EdDSA", "kid": "ed1"}), claims, |input| {
                ed.sign(input.as_bytes()).to_bytes().to_vec()
            })
        };
        let now = now_secs();

        let mut claims = base_claims();
        claims["exp"] = json!(now - 3600);
        assert!(matches!(
            v.verify(&sign(&claims)).await.unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));

        let mut claims = base_claims();
        claims["nbf"] = json!(now + 3600);
        assert!(matches!(
            v.verify(&sign(&claims)).await.unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));

        let mut claims = base_claims();
        claims["iss"] = json!("https://evil.test");
        assert!(matches!(
            v.verify(&sign(&claims)).await.unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));

        let mut claims = base_claims();
        claims["aud"] = json!("other-service");
        assert!(matches!(
            v.verify(&sign(&claims)).await.unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));

        let mut claims = base_claims();
        claims["scope"] = json!("write");
        let err = v.verify(&sign(&claims)).await.unwrap_err();
        assert!(matches!(err, JwtVerifyError::Forbidden(_)), "{err:?}");
        assert_eq!(err.status_code(), 403);
    }

    struct MockJwks {
        addr: SocketAddr,
        hits: Arc<AtomicUsize>,
        body: Arc<std::sync::Mutex<String>>,
        handle: tokio::task::JoinHandle<()>,
    }

    async fn start_mock_jwks(body: Value) -> MockJwks {
        use axum::extract::State;
        use axum::response::IntoResponse;
        use axum::routing::get;
        let hits = Arc::new(AtomicUsize::new(0));
        let body = Arc::new(std::sync::Mutex::new(body.to_string()));
        let hits_inner = hits.clone();
        let body_inner = body.clone();
        let app = axum::Router::new()
            .route(
                "/jwks.json",
                get(move |State(body): State<Arc<std::sync::Mutex<String>>>| {
                    let hits = hits_inner.clone();
                    let body = body.clone();
                    let _ = &body_inner;
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let text = body.lock().unwrap().clone();
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            text,
                        )
                            .into_response()
                    }
                }),
            )
            .with_state(body.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        MockJwks {
            addr,
            hits,
            body,
            handle,
        }
    }

    fn remote_config(addr: SocketAddr) -> JwtAuthConfig {
        JwtAuthConfig {
            jwks_url: Some(format!("http://{addr}/jwks.json")),
            allow_insecure_http: true,
            allow_private_ips: true,
            issuer: Some("https://idp.test".to_owned()),
            audience: Some("api".to_owned()),
            required_scopes: vec!["read".to_owned()],
            ..JwtAuthConfig::default()
        }
    }

    #[tokio::test]
    async fn kid_rotation_triggers_exactly_one_fetch_under_concurrency() {
        let (ed1, jwk1) = ed_key();
        let mock = start_mock_jwks(json!({"keys": [jwk1]})).await;
        let v = Arc::new(JwtVerifier::new(
            remote_config(mock.addr),
            Arc::new(JwksCache::new(None)),
        ));
        let token1 = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1"}),
            &base_claims(),
            |input| ed1.sign(input.as_bytes()).to_bytes().to_vec(),
        );
        v.verify(&token1).await.unwrap();
        assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

        // Rotate to a new kid and hammer it concurrently.
        let ed2 = EdSigningKey::from_bytes(&[11u8; 32]);
        let jwk2 = json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "ed2", "alg": "EdDSA",
            "x": b64(&ed2.verifying_key().to_bytes())
        });
        *mock.body.lock().unwrap() = json!({"keys": [jwk2]}).to_string();
        let token2 = token_with(
            &json!({"alg": "EdDSA", "kid": "ed2"}),
            &base_claims(),
            |input| ed2.sign(input.as_bytes()).to_bytes().to_vec(),
        );
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let v = v.clone();
            let token2 = token2.clone();
            tasks.push(tokio::spawn(async move { v.verify(&token2).await }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(mock.hits.load(Ordering::SeqCst), 2);
        mock.handle.abort();
    }

    #[tokio::test]
    async fn unknown_kid_refresh_is_rate_limited() {
        let (ed, ed_jwk) = ed_key();
        let mock = start_mock_jwks(json!({"keys": [ed_jwk]})).await;
        let v = JwtVerifier::new(remote_config(mock.addr), Arc::new(JwksCache::new(None)));
        let good = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1"}),
            &base_claims(),
            |input| ed.sign(input.as_bytes()).to_bytes().to_vec(),
        );
        v.verify(&good).await.unwrap();
        assert_eq!(mock.hits.load(Ordering::SeqCst), 1);

        for kid in ["nope-1", "nope-2"] {
            let token = token_with(
                &json!({"alg": "EdDSA", "kid": kid}),
                &base_claims(),
                |input| ed.sign(input.as_bytes()).to_bytes().to_vec(),
            );
            let err = v.verify(&token).await.unwrap_err();
            assert!(matches!(err, JwtVerifyError::Unauthorized(_)), "{err:?}");
        }
        // Exactly one forced refresh for the first unknown kid, none for the second.
        assert_eq!(mock.hits.load(Ordering::SeqCst), 2);
        mock.handle.abort();
    }

    #[tokio::test]
    async fn lkg_disk_fallback_survives_restart_and_outage() {
        let dir = tempfile::tempdir().unwrap();
        let (ed, ed_jwk) = ed_key();
        let mock = start_mock_jwks(json!({"keys": [ed_jwk]})).await;
        let config = remote_config(mock.addr);
        let token = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1"}),
            &base_claims(),
            |input| ed.sign(input.as_bytes()).to_bytes().to_vec(),
        );
        JwtVerifier::new(
            config.clone(),
            Arc::new(JwksCache::new(Some(dir.path().to_path_buf()))),
        )
        .verify(&token)
        .await
        .unwrap();

        mock.handle.abort();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Fresh cache (simulated restart) with the IdP unreachable.
        let restarted = JwtVerifier::new(
            config,
            Arc::new(JwksCache::new(Some(dir.path().to_path_buf()))),
        );
        restarted.verify(&token).await.unwrap();
    }

    #[tokio::test]
    async fn disk_lkg_entry_is_backdated_so_refresh_retries_after_min_interval() {
        let dir = tempfile::tempdir().unwrap();
        let cache = JwksCache::new(Some(dir.path().to_path_buf()));
        let url = "http://127.0.0.1:1/jwks.json".to_owned();
        let doc = r#"{"keys":[]}"#;
        cache.persist_disk(&url, doc);
        let config = JwtAuthConfig {
            jwks_url: Some(url.clone()),
            allow_insecure_http: true,
            allow_private_ips: true,
            jwks_refresh: vaelway_core::types::ConfigDuration::from_secs(3600),
            jwks_min_refresh_interval: vaelway_core::types::ConfigDuration::from_millis(1),
            ..JwtAuthConfig::default()
        };
        let got = cache.get_jwks(&config).await.unwrap();
        assert_eq!(&*got, doc);
        let entry = cache.entry_for(&config, &url);
        let cached = entry.cached.read().await.clone().unwrap();
        assert!(
            cached.fetched_at.elapsed() >= std::time::Duration::from_secs(3599),
            "disk LKG must be backdated by jwks_refresh, elapsed {:?}",
            cached.fetched_at.elapsed()
        );
    }

    #[tokio::test]
    async fn ssrf_metadata_jwks_url_is_unavailable() {
        let config = JwtAuthConfig {
            jwks_url: Some("https://169.254.169.254/jwks.json".to_owned()),
            ..JwtAuthConfig::default()
        };
        let token = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1"}),
            &base_claims(),
            |input| {
                EdSigningKey::from_bytes(&[9u8; 32])
                    .sign(input.as_bytes())
                    .to_bytes()
                    .to_vec()
            },
        );
        let err = JwtVerifier::new(config, Arc::new(JwksCache::new(None)))
            .verify(&token)
            .await
            .unwrap_err();
        assert!(matches!(err, JwtVerifyError::Unavailable(_)), "{err:?}");
    }

    #[test]
    fn verify_with_jwks_json_enforces_nonce() {
        let (ed, ed_jwk) = ed_key();
        let v = verifier(inline_config(json!({"keys": [ed_jwk]})));
        let mut claims = base_claims();
        claims["nonce"] = json!("n-123");
        let token = token_with(&json!({"alg": "EdDSA", "kid": "ed1"}), &claims, |input| {
            ed.sign(input.as_bytes()).to_bytes().to_vec()
        });
        let jwks = json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "kid": "ed1", "alg": "EdDSA",
            "x": b64(&ed.verifying_key().to_bytes())
        }]})
        .to_string();
        v.verify_with_jwks_json(&token, &jwks, Some("n-123"))
            .unwrap();
        let err = v
            .verify_with_jwks_json(&token, &jwks, Some("wrong"))
            .unwrap_err();
        assert!(matches!(err, JwtVerifyError::Unauthorized(_)), "{err:?}");
    }
    #[tokio::test]
    async fn rejects_enc_and_encrypt_key_ops_keys() {
        let (ed, ed_jwk) = ed_key();
        let token = token_with(
            &json!({"alg": "EdDSA", "kid": "ed1"}),
            &base_claims(),
            |i| ed.sign(i.as_bytes()).to_bytes().to_vec(),
        );
        for mut jwk in [ed_jwk.clone(), ed_jwk.clone()] {
            if jwk.get("use").is_none() && jwk.get("key_ops").is_none() {
                jwk["use"] = json!("enc");
            } else {
                jwk["key_ops"] = json!(["encrypt"]);
            }
            let err = verifier(inline_config(json!({"keys": [jwk]})))
                .verify(&token)
                .await
                .unwrap_err();
            assert!(matches!(err, JwtVerifyError::Unauthorized(_)), "{err:?}");
        }
        // key_ops ["encrypt"] variant explicitly
        let mut jwk = ed_jwk.clone();
        jwk["key_ops"] = json!(["encrypt"]);
        assert!(
            verifier(inline_config(json!({"keys": [jwk]})))
                .verify(&token)
                .await
                .is_err()
        );
        let _ = ed_jwk;
    }

    #[tokio::test]
    async fn rejects_even_exponent_and_oversized_rsa_modulus() {
        let (signer, mut jwk) = rsa_key(2048, "rsa1").await;
        let token = token_with(
            &json!({"alg": "RS256", "kid": "rsa1"}),
            &base_claims(),
            |i| rsa_sign(&signer, i),
        );
        jwk["e"] = json!(b64(&[2u8]));
        assert!(matches!(
            verifier(inline_config(json!({"keys": [jwk.clone()]})))
                .verify(&token)
                .await
                .unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));
        // >8192 bits: 1025-byte modulus with top bit set.
        let mut big = vec![0u8; 1025];
        big[0] = 0x80;
        jwk["e"] = json!(b64(&[1u8, 0, 1]));
        jwk["n"] = json!(b64(&big));
        assert!(matches!(
            verifier(inline_config(json!({"keys": [jwk]})))
                .verify(&token)
                .await
                .unwrap_err(),
            JwtVerifyError::Unauthorized(_)
        ));
    }
}
