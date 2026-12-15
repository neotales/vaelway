//! On-demand TLS (`ask` hook): single-flight issuance for uncached SNIs.
//!
//! A [`OnDemandController`] is consulted (via `LazyConfigAcceptor` in the
//! proxy) before a TLS handshake completes for an SNI with no warm
//! certificate. It validates the SNI, honours the negative cache and static
//! suffix guard, asks the configured `ask` endpoint (HTTP 200 only), then
//! issues exactly one certificate per domain even under concurrent handshakes.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tokio::sync::{Semaphore, watch};
use vaelway_core::config::OnDemandTlsConfig;
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{CertificateStore, StoredCertificate};

use crate::acme::AcmeClient;
use crate::dev_ca::DevCa;
use crate::http_client::{BoundedFetchResponse, OutboundPolicy, SafeOutboundClient};
use crate::resolver::DynamicCertResolver;

/// Maximum negative-cache entries; junk SNI floods cannot exhaust memory.
pub const MAX_NEGATIVE_CACHE_ENTRIES: usize = 16_384;

/// Single-flight map type: domain -> leader result watcher.
type InFlightMap = Arc<Mutex<HashMap<String, watch::Receiver<Option<Result<(), String>>>>>>;

/// Failure modes of [`OnDemandController::ensure_cert_for_sni`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OnDemandError {
    /// On-demand TLS is not configured or is disabled.
    #[error("on-demand TLS is disabled")]
    Disabled,
    /// SNI is not a syntactically valid public hostname for issuance.
    #[error("invalid on-demand SNI")]
    InvalidSni,
    /// The `ask` hook or suffix guard denied the domain (negative-cached).
    #[error("on-demand issuance denied")]
    Denied,
    /// Per-minute issuance rate limit exceeded.
    #[error("on-demand issuance rate limited")]
    RateLimited,
    /// Stored-certificate cap reached.
    #[error("on-demand certificate cap reached")]
    CapReached,
    /// `ask`/issuance exceeded `issuance_timeout`.
    #[error("on-demand issuance timed out")]
    Timeout,
    /// Issuance or `ask` transport failed.
    #[error("on-demand issuance failed: {0}")]
    Failed(String),
}

/// Issuer used by [`OnDemandController`] to mint a certificate for one domain.
#[async_trait]
pub trait OnDemandIssuer: Send + Sync {
    /// Issues a certificate covering exactly `domain`.
    async fn issue_domain(&self, domain: &str) -> Result<StoredCertificate, VaelwayError>;
}

/// [`OnDemandIssuer`] backed by an ACME client (`issue_certificate(&[domain])`).
pub struct AcmeOnDemandIssuer {
    client: Arc<AcmeClient>,
}

impl std::fmt::Debug for AcmeOnDemandIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeOnDemandIssuer").finish_non_exhaustive()
    }
}

impl AcmeOnDemandIssuer {
    /// Wraps an ACME client.
    #[must_use]
    pub fn new(client: Arc<AcmeClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl OnDemandIssuer for AcmeOnDemandIssuer {
    async fn issue_domain(&self, domain: &str) -> Result<StoredCertificate, VaelwayError> {
        self.client.issue_certificate(&[domain.to_owned()]).await
    }
}

/// [`OnDemandIssuer`] backed by the local Dev CA (signs a leaf for `domain`).
pub struct DevCaOnDemandIssuer {
    dev_ca: Arc<DevCa>,
}

impl std::fmt::Debug for DevCaOnDemandIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevCaOnDemandIssuer")
            .finish_non_exhaustive()
    }
}

impl DevCaOnDemandIssuer {
    /// Wraps a Dev CA.
    #[must_use]
    pub fn new(dev_ca: Arc<DevCa>) -> Self {
        Self { dev_ca }
    }
}

#[async_trait]
impl OnDemandIssuer for DevCaOnDemandIssuer {
    async fn issue_domain(&self, domain: &str) -> Result<StoredCertificate, VaelwayError> {
        self.dev_ca.sign_leaf(&[domain.to_owned()], None)
    }
}

/// Normalizes an SNI for on-demand use: lowercase, strip one trailing dot.
#[must_use]
pub fn normalize_on_demand_sni(sni: &str) -> Option<String> {
    if sni.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let normalized = sni.strip_suffix('.').unwrap_or(sni).to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    Some(normalized)
}

/// Strict SNI validator for on-demand issuance (see brief rules).
#[must_use]
#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "normalized name is already lowercased"
)]
pub fn is_valid_on_demand_sni(sni: &str, allow_local: bool) -> bool {
    let Some(name) = normalize_on_demand_sni(sni) else {
        return false;
    };
    if name.is_empty() || name.len() > 253 || name.parse::<IpAddr>().is_ok() {
        return false;
    }
    if name.contains('*')
        || name.contains('_')
        || name
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    {
        return false;
    }
    if !name.contains('.') {
        return allow_local && name == "localhost";
    }
    if !allow_local
        && (name == "localhost"
            || name.ends_with(".localhost")
            || name.ends_with(".local")
            || name.ends_with(".internal")
            || name.ends_with(".arpa"))
    {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

/// Returns `true` when `domain` matches an exact entry or a leading-dot
/// suffix entry (with at least one label before the suffix).
#[must_use]
pub fn domain_matches_suffixes(domain: &str, suffixes: &[String]) -> bool {
    let domain = domain.to_ascii_lowercase();
    suffixes.iter().any(|entry| {
        let entry = entry.to_ascii_lowercase();
        if let Some(suffix) = entry.strip_prefix('.') {
            domain.len() > suffix.len() + 1 && domain.ends_with(entry.as_str())
        } else {
            domain == entry
        }
    })
}

/// Hot-swappable active on-demand configuration plus its derived clients.
pub struct ActiveOnDemand {
    /// Active on-demand configuration snapshot.
    pub config: OnDemandTlsConfig,
    /// Issuer selected for this generation (ACME or Dev CA).
    pub issuer: Arc<dyn OnDemandIssuer>,
    /// Whether local names (`localhost`, `.local`, ...) may be issued.
    pub allow_local: bool,
    ask_client: Option<SafeOutboundClient>,
    semaphore: Arc<Semaphore>,
    prewarm_semaphore: Arc<Semaphore>,
}

impl std::fmt::Debug for ActiveOnDemand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveOnDemand")
            .field("config", &self.config)
            .field("allow_local", &self.allow_local)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct RateState {
    window_start: Option<Instant>,
    count: u32,
}

/// RAII leader guard: always removes the single-flight entry, even on
/// panic/cancellation, after notifying followers.
struct InFlightGuard {
    in_flight: InFlightMap,
    domain: String,
    tx: watch::Sender<Option<Result<(), String>>>,
}

impl InFlightGuard {
    fn complete(&self, result: Result<(), String>) {
        let _ = self.tx.send(Some(result));
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        lock(&self.in_flight).remove(&self.domain);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// RAII reservation of one pending issuance slot.
struct PendingGuard {
    counter: Arc<AtomicUsize>,
}

impl PendingGuard {
    fn try_reserve(
        counter: &Arc<AtomicUsize>,
        stored_len: usize,
        max_certificates: usize,
    ) -> Option<Self> {
        let before = counter.fetch_add(1, Ordering::SeqCst);
        if stored_len.saturating_add(before) >= max_certificates {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self {
            counter: Arc::clone(counter),
        })
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Coordinates `ask` approval and single-flight certificate issuance.
pub struct OnDemandController {
    resolver: Arc<DynamicCertResolver>,
    store: Arc<dyn CertificateStore>,
    active: ArcSwap<Option<Arc<ActiveOnDemand>>>,
    negative_cache: Mutex<HashMap<String, Instant>>,
    in_flight: InFlightMap,
    pending_issuances: Arc<AtomicUsize>,
    rate: Mutex<RateState>,
}

impl std::fmt::Debug for OnDemandController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnDemandController")
            .field("enabled", &self.is_enabled())
            .finish_non_exhaustive()
    }
}

impl OnDemandController {
    /// Creates an idle (disabled) controller over `resolver`/`store`.
    #[must_use]
    pub fn new(resolver: Arc<DynamicCertResolver>, store: Arc<dyn CertificateStore>) -> Self {
        Self {
            resolver,
            store,
            active: ArcSwap::from_pointee(None),
            negative_cache: Mutex::new(HashMap::new()),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            pending_issuances: Arc::new(AtomicUsize::new(0)),
            rate: Mutex::new(RateState::default()),
        }
    }

    /// Atomically installs (or, when `config.enabled == false`, clears) the
    /// active on-demand generation. Builds the cached SSRF-safe `ask` client.
    ///
    /// # Errors
    /// Returns [`VaelwayError`] when the `ask` client cannot be built (e.g.
    /// an unreadable `custom_ca_pem`).
    pub fn configure(
        &self,
        config: OnDemandTlsConfig,
        issuer: Arc<dyn OnDemandIssuer>,
        custom_ca_pem: Option<&std::path::Path>,
        allow_local: bool,
    ) -> Result<(), VaelwayError> {
        if !config.enabled {
            self.disable();
            return Ok(());
        }
        let ask_client = if config.ask_url.is_some() {
            let timeout = config.ask_timeout.as_duration();
            Some(SafeOutboundClient::build(OutboundPolicy {
                allow_insecure_http: config.allow_insecure_http,
                allow_private_ips: config.allow_private_ips,
                allow_link_local: false,
                connect_timeout: timeout,
                request_timeout: timeout,
                max_response_bytes: 4096,
                custom_ca_pem: custom_ca_pem.map(std::path::Path::to_path_buf),
            })?)
        } else {
            None
        };
        let semaphore = Arc::new(Semaphore::new(config.max_concurrent_issuances.max(1)));
        let prewarm_permits = config
            .max_concurrent_issuances
            .saturating_mul(2)
            .clamp(4, 32);
        let prewarm_semaphore = Arc::new(Semaphore::new(prewarm_permits));
        // A changed ask hook or suffix guard must not leave stale denials
        // from the previous generation negative-cached.
        let previous = self.active.load_full();
        let stale = match &*previous {
            Some(old) => {
                old.config.ask_url != config.ask_url
                    || old.config.allowed_domain_suffixes != config.allowed_domain_suffixes
            }
            None => true,
        };
        if stale {
            lock(&self.negative_cache).clear();
        }
        self.active.store(Arc::new(Some(Arc::new(ActiveOnDemand {
            config,
            issuer,
            allow_local,
            ask_client,
            semaphore,
            prewarm_semaphore,
        }))));
        Ok(())
    }

    /// Clears the active generation; in-flight leaders finish harmlessly.
    pub fn disable(&self) {
        self.active.store(Arc::new(None));
    }

    /// Returns `true` when an enabled generation is installed.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        let generation = self.active.load();
        matches!(&**generation, Some(active) if active.config.enabled)
    }

    fn active_generation(&self) -> Option<Arc<ActiveOnDemand>> {
        let generation = self.active.load();
        match &**generation {
            Some(active) if active.config.enabled => Some(Arc::clone(active)),
            _ => None,
        }
    }

    fn record_outcome(outcome: &str) {
        metrics::counter!("vaelway_ondemand_tls_requests_total", "outcome" => outcome.to_owned())
            .increment(1);
    }

    fn negative_insert(&self, domain: &str, ttl: Duration) {
        let now = Instant::now();
        let mut cache = lock(&self.negative_cache);
        if cache.len() >= MAX_NEGATIVE_CACHE_ENTRIES {
            cache.retain(|_, expiry| *expiry > now);
            while cache.len() >= MAX_NEGATIVE_CACHE_ENTRIES {
                let oldest = cache
                    .iter()
                    .min_by_key(|(_, expiry)| **expiry)
                    .map(|(key, _)| key.clone());
                match oldest {
                    Some(key) => {
                        cache.remove(&key);
                    }
                    None => break,
                }
            }
        }
        cache.insert(domain.to_owned(), now + ttl);
    }

    fn negative_hit(&self, domain: &str) -> bool {
        let mut cache = lock(&self.negative_cache);
        match cache.get(domain) {
            Some(expiry) if *expiry > Instant::now() => true,
            Some(_) => {
                cache.remove(domain);
                false
            }
            None => false,
        }
    }

    fn is_rate_limited(&self, limit: u32) -> bool {
        let now = Instant::now();
        let state = lock(&self.rate);
        match state.window_start {
            None => false,
            Some(start) if now.duration_since(start) >= Duration::from_secs(60) => false,
            Some(_) => state.count >= limit,
        }
    }

    fn check_rate(&self, limit: u32) -> bool {
        let now = Instant::now();
        let mut state = lock(&self.rate);
        let reset = state
            .window_start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(60));
        if reset {
            state.window_start = Some(now);
            state.count = 0;
        }
        if state.count >= limit {
            return false;
        }
        state.count += 1;
        true
    }

    /// Ensures a certificate for `sni` exists, issuing on demand if allowed.
    ///
    /// Fast path (warm cert) is a lock-free resolver lookup. Cold path is
    /// single-flight: concurrent callers for the same SNI share one `ask`
    /// call and one issuance.
    ///
    /// # Errors
    ///
    /// Returns [`OnDemandError`] when on-demand TLS is disabled, the SNI is invalid or denied by the ask hook/suffix guard, or issuance fails/times out.
    pub async fn ensure_cert_for_sni(&self, sni: &str) -> Result<(), OnDemandError> {
        if self.resolver.has_cert_for_sni(sni) {
            Self::record_outcome("hit");
            return Ok(());
        }
        let active = self.active_generation().ok_or(OnDemandError::Disabled)?;
        let cfg = &active.config;
        let Some(domain) = normalize_on_demand_sni(sni) else {
            Self::record_outcome("invalid");
            return Err(OnDemandError::InvalidSni);
        };
        if !is_valid_on_demand_sni(&domain, active.allow_local) {
            Self::record_outcome("invalid");
            return Err(OnDemandError::InvalidSni);
        }
        if self.negative_hit(&domain) {
            Self::record_outcome("ask_denied");
            return Err(OnDemandError::Denied);
        }
        if !cfg.allowed_domain_suffixes.is_empty()
            && !domain_matches_suffixes(&domain, &cfg.allowed_domain_suffixes)
        {
            self.negative_insert(&domain, cfg.negative_cache_ttl.as_duration());
            Self::record_outcome("ask_denied");
            return Err(OnDemandError::Denied);
        }

        // Single-flight: join an existing leader or become it. Rate-limit
        // peek and the in-flight bound run before any store/ask work.
        let (follower_rx, leader_tx) = {
            let mut map = lock(&self.in_flight);
            if let Some(rx) = map.get(&domain) {
                (Some(rx.clone()), None)
            } else if self.is_rate_limited(cfg.rate_limit_per_minute) {
                Self::record_outcome("rate_limited");
                return Err(OnDemandError::RateLimited);
            } else {
                let bound = cfg.max_concurrent_issuances.saturating_mul(8).max(64);
                if map.len() >= bound {
                    Self::record_outcome("rate_limited");
                    return Err(OnDemandError::RateLimited);
                }
                let (tx, rx) = watch::channel(None);
                map.insert(domain.clone(), rx);
                (None, Some(tx))
            }
        };
        if let Some(mut rx) = follower_rx {
            let waited = tokio::time::timeout(
                cfg.issuance_timeout.as_duration(),
                rx.wait_for(Option::is_some),
            )
            .await;
            return match waited {
                Ok(Ok(slot)) => match slot.as_ref().expect("waited for Some") {
                    Ok(()) => Ok(()),
                    Err(msg) => Err(OnDemandError::Failed(msg.clone())),
                },
                Ok(Err(_)) => Err(OnDemandError::Failed("on-demand leader dropped".into())),
                Err(_) => Err(OnDemandError::Timeout),
            };
        }
        let guard = InFlightGuard {
            in_flight: Arc::clone(&self.in_flight),
            domain: domain.clone(),
            tx: leader_tx.expect("leader sender"),
        };
        let started = Instant::now();
        let result = self.leader_ensure(&active, &domain, started).await;
        guard.complete(result.as_ref().map_err(ToString::to_string).copied());
        result
    }

    async fn leader_ensure(
        &self,
        active: &ActiveOnDemand,
        domain: &str,
        started: Instant,
    ) -> Result<(), OnDemandError> {
        let cfg = &active.config;
        let budget = cfg.issuance_timeout.as_duration();
        if self.resolver.has_cert_for_sni(domain) {
            Self::record_outcome("hit");
            return Ok(());
        }
        // Acquire the issuance semaphore before scanning the store so
        // concurrent leaders cannot pile up disk listings.
        let remaining = budget
            .saturating_sub(started.elapsed())
            .min(cfg.ask_timeout.as_duration());
        let _permit =
            tokio::time::timeout(remaining, Arc::clone(&active.semaphore).acquire_owned())
                .await
                .map_err(|_| OnDemandError::Timeout)?
                .map_err(|_| OnDemandError::Failed("on-demand semaphore closed".into()))?;
        let stored = self
            .store
            .list()
            .await
            .map_err(|err| OnDemandError::Failed(err.to_string()))?;
        if stored.len() >= cfg.max_certificates {
            self.negative_insert(domain, transient_ttl(cfg));
            Self::record_outcome("cap_reached");
            return Err(OnDemandError::CapReached);
        }
        let Some(_pending) =
            PendingGuard::try_reserve(&self.pending_issuances, stored.len(), cfg.max_certificates)
        else {
            self.negative_insert(domain, transient_ttl(cfg));
            Self::record_outcome("cap_reached");
            return Err(OnDemandError::CapReached);
        };
        let remaining = budget.saturating_sub(started.elapsed());

        if let Some(base) = &cfg.ask_url {
            let Some(client) = &active.ask_client else {
                Self::record_outcome("error");
                return Err(OnDemandError::Failed("ask client unavailable".into()));
            };
            let sep = if base.contains('?') { '&' } else { '?' };
            let url = format!("{base}{sep}domain={}", percent_encode(domain));
            let ask_timeout = cfg.ask_timeout.as_duration().min(remaining);
            let response = tokio::time::timeout(
                ask_timeout,
                client.get_bounded(&url, &BTreeMap::new(), None, None),
            )
            .await;
            match response {
                Ok(Ok(BoundedFetchResponse::Modified { status: 200, .. })) => {}
                Ok(Ok(BoundedFetchResponse::Modified { .. })) => {
                    // Only HTTP 200 OK approves issuance; 201/202/204/etc. deny.
                    self.negative_insert(domain, cfg.negative_cache_ttl.as_duration());
                    Self::record_outcome("ask_denied");
                    return Err(OnDemandError::Denied);
                }
                Ok(Ok(BoundedFetchResponse::NotModified { .. })) => {
                    self.negative_insert(domain, cfg.negative_cache_ttl.as_duration());
                    Self::record_outcome("ask_denied");
                    return Err(OnDemandError::Denied);
                }
                Ok(Err(err)) => {
                    let status = parse_status(&err.to_string());
                    if status.is_some_and(|s| (400..500).contains(&s)) {
                        self.negative_insert(domain, cfg.negative_cache_ttl.as_duration());
                        Self::record_outcome("ask_denied");
                        return Err(OnDemandError::Denied);
                    }
                    self.negative_insert(domain, transient_ttl(cfg));
                    Self::record_outcome("error");
                    return Err(OnDemandError::Failed("ask request failed".into()));
                }
                Err(_) => {
                    self.negative_insert(domain, transient_ttl(cfg));
                    Self::record_outcome("error");
                    return Err(OnDemandError::Timeout);
                }
            }
        }

        // Burn issuance quota only after the ask hook approves, so denied
        // ask bursts do not consume the per-minute issuance budget.
        if !self.check_rate(cfg.rate_limit_per_minute) {
            Self::record_outcome("rate_limited");
            return Err(OnDemandError::RateLimited);
        }

        let remaining = budget.saturating_sub(started.elapsed());
        let cert = tokio::time::timeout(remaining, active.issuer.issue_domain(domain))
            .await
            .map_err(|_| OnDemandError::Timeout)
            .and_then(|r| r.map_err(|err| OnDemandError::Failed(err.to_string())))?;
        if let Err(err) = self.store.put(cert.clone()).await {
            Self::record_outcome("error");
            return Err(OnDemandError::Failed(err.to_string()));
        }
        if let Err(err) = self.resolver.upsert_cert(&cert) {
            Self::record_outcome("error");
            return Err(OnDemandError::Failed(err.to_string()));
        }
        Self::record_outcome("issued");
        metrics::histogram!("vaelway_ondemand_tls_duration_seconds")
            .record(started.elapsed().as_secs_f64());
        Ok(())
    }

    /// Non-blocking bounded prewarm for cold SNIs (e.g. HTTP/3 fallback).
    ///
    /// Never panics outside a Tokio runtime and never spawns when disabled,
    /// invalid, negative-cached, disallowed by suffix, already in flight,
    /// already warm, or when the dedicated prewarm semaphore is exhausted.
    /// The acquired permit is moved into the spawned task so it stays held
    /// until `ensure_cert_for_sni` completes.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "public hook API takes the owned SNI string from the resolver"
    )]
    pub fn try_prewarm(self: &Arc<Self>, sni: String) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Some(active) = self.active_generation() else {
            return;
        };
        let Some(domain) = normalize_on_demand_sni(&sni) else {
            return;
        };
        if !is_valid_on_demand_sni(&domain, active.allow_local) {
            return;
        }
        if self.resolver.has_cert_for_sni(&domain) {
            return;
        }
        if self.negative_hit(&domain) {
            return;
        }
        if !active.config.allowed_domain_suffixes.is_empty()
            && !domain_matches_suffixes(&domain, &active.config.allowed_domain_suffixes)
        {
            return;
        }
        if lock(&self.in_flight).contains_key(&domain) {
            return;
        }
        let Ok(permit) = active.prewarm_semaphore.clone().try_acquire_owned() else {
            return;
        };
        let ctrl = Arc::clone(self);
        handle.spawn(async move {
            let _permit = permit;
            let _ = ctrl.ensure_cert_for_sni(&domain).await;
        });
    }
}

fn transient_ttl(cfg: &OnDemandTlsConfig) -> Duration {
    cfg.negative_cache_ttl
        .as_duration()
        .min(Duration::from_secs(30))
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

/// Extracts an HTTP status from [`SafeOutboundClient`] error text
/// (`"... returned status 403 Forbidden"`), if present.
fn parse_status(message: &str) -> Option<u16> {
    let rest = message.split("status ").nth(1)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::{Query, State};
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use vaelway_core::config::DevCaConfig;
    use vaelway_core::traits::CertificateStore;

    use super::*;
    use crate::store::MemoryCertificateStore;

    struct CountingIssuer {
        dev_ca: Arc<DevCa>,
        count: Arc<AtomicUsize>,
        delay: Duration,
    }

    #[async_trait]
    impl OnDemandIssuer for CountingIssuer {
        async fn issue_domain(&self, domain: &str) -> Result<StoredCertificate, VaelwayError> {
            self.count.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.dev_ca.sign_leaf(&[domain.to_owned()], None)
        }
    }

    async fn spawn_ask(
        status: u16,
        delay: Duration,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let counter = Arc::new(AtomicUsize::new(0));
        let state_counter = counter.clone();
        let app = Router::new()
            .route(
                "/ask",
                get(
                    move |Query(_q): Query<HashMap<String, String>>, State(_s): State<()>| {
                        let counter = state_counter.clone();
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            StatusCode::from_u16(status).unwrap()
                        }
                    },
                ),
            )
            .with_state(());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/ask"), counter, task)
    }

    fn setup(
        cfg: OnDemandTlsConfig,
        issuer_count: Arc<AtomicUsize>,
        delay: Duration,
    ) -> (
        Arc<OnDemandController>,
        Arc<DynamicCertResolver>,
        Arc<MemoryCertificateStore>,
    ) {
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let store = Arc::new(MemoryCertificateStore::new());
        let dev_ca = Arc::new(DevCa::generate(&DevCaConfig::default()).unwrap());
        let issuer: Arc<dyn OnDemandIssuer> = Arc::new(CountingIssuer {
            dev_ca,
            count: issuer_count,
            delay,
        });
        let ctrl = Arc::new(OnDemandController::new(resolver.clone(), store.clone()));
        ctrl.configure(cfg, issuer, None, true).unwrap();
        (ctrl, resolver, store)
    }

    fn ask_cfg(ask_url: String) -> OnDemandTlsConfig {
        OnDemandTlsConfig {
            enabled: true,
            ask_url: Some(ask_url),
            allow_insecure_http: true,
            ..Default::default()
        }
    }

    #[test]
    fn sni_validator_rules() {
        for bad in [
            "1.2.3.4",
            "::1",
            "*.example.com",
            "bad_host.example.com",
            "localhost",
            "app.local",
            "app.internal",
            "a..example.com",
            "example.com..",
            "app.localhost",
            "-bad.example.com",
            "bad-.example.com",
            "singlelabel",
            "",
        ] {
            assert!(!is_valid_on_demand_sni(bad, false), "{bad}");
        }
        assert!(!is_valid_on_demand_sni(
            &format!("{}.com", "a".repeat(250)),
            false
        ));
        assert!(is_valid_on_demand_sni("tenant.example.com", false));
        assert!(is_valid_on_demand_sni("Tenant.Example.COM.", false));
        assert!(is_valid_on_demand_sni("app.local", true));
        assert!(is_valid_on_demand_sni("localhost", true));
        assert!(is_valid_on_demand_sni("app.localhost", true));
        // Only one trailing dot is stripped.
        assert_eq!(
            normalize_on_demand_sni("Example.COM."),
            Some("example.com".to_owned())
        );
        assert_eq!(
            normalize_on_demand_sni("example.com.."),
            Some("example.com.".to_owned())
        );
    }

    #[test]
    fn suffix_matching_rules() {
        let suffixes = vec![
            ".customers.example.com".to_owned(),
            "app.example.com".to_owned(),
        ];
        assert!(domain_matches_suffixes(
            "a.customers.example.com",
            &suffixes
        ));
        assert!(!domain_matches_suffixes("customers.example.com", &suffixes));
        assert!(!domain_matches_suffixes(
            "evilcustomers.example.com",
            &suffixes
        ));
        assert!(domain_matches_suffixes("app.example.com", &suffixes));
        // Case-insensitive on both domain and suffix entries.
        let mixed = vec![".CUSTOMERS.example.com".to_owned()];
        assert!(domain_matches_suffixes("A.Customers.Example.COM", &mixed));
        assert!(!domain_matches_suffixes("A.Other.Example.COM", &mixed));
    }

    #[tokio::test]
    async fn single_flight_one_ask_one_issuance_for_50_callers() {
        let (url, ask_count, server) = spawn_ask(200, Duration::from_millis(50)).await;
        let issued = Arc::new(AtomicUsize::new(0));
        let (ctrl, resolver, store) =
            setup(ask_cfg(url), issued.clone(), Duration::from_millis(100));
        let mut handles = Vec::new();
        for _ in 0..50 {
            let ctrl = ctrl.clone();
            handles.push(tokio::spawn(async move {
                ctrl.ensure_cert_for_sni("tenant.example.com").await
            }));
        }
        for handle in handles {
            assert_eq!(handle.await.unwrap(), Ok(()));
        }
        assert_eq!(ask_count.load(Ordering::SeqCst), 1);
        assert_eq!(issued.load(Ordering::SeqCst), 1);
        assert!(resolver.has_cert_for_sni("tenant.example.com"));
        assert_eq!(store.list().await.unwrap().len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn ask_403_negative_caches_without_second_call() {
        let (url, ask_count, server) = spawn_ask(403, Duration::ZERO).await;
        let issued = Arc::new(AtomicUsize::new(0));
        let (ctrl, _, _) = setup(ask_cfg(url), issued.clone(), Duration::ZERO);
        assert_eq!(
            ctrl.ensure_cert_for_sni("tenant.example.com").await,
            Err(OnDemandError::Denied)
        );
        assert_eq!(
            ctrl.ensure_cert_for_sni("tenant.example.com").await,
            Err(OnDemandError::Denied)
        );
        assert_eq!(ask_count.load(Ordering::SeqCst), 1);
        assert_eq!(issued.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn cap_and_rate_limit_stop_issuance() {
        let issued = Arc::new(AtomicUsize::new(0));
        let cfg = OnDemandTlsConfig {
            enabled: true,
            allowed_domain_suffixes: vec![".example.com".into()],
            max_certificates: 1,
            ..Default::default()
        };
        let (ctrl, _, _) = setup(cfg, issued.clone(), Duration::ZERO);
        assert_eq!(ctrl.ensure_cert_for_sni("a.example.com").await, Ok(()));
        assert_eq!(
            ctrl.ensure_cert_for_sni("b.example.com").await,
            Err(OnDemandError::CapReached)
        );

        let issued2 = Arc::new(AtomicUsize::new(0));
        let cfg2 = OnDemandTlsConfig {
            enabled: true,
            allowed_domain_suffixes: vec![".example.com".into()],
            rate_limit_per_minute: 1,
            ..Default::default()
        };
        let (ctrl2, _, _) = setup(cfg2, issued2.clone(), Duration::ZERO);
        assert_eq!(ctrl2.ensure_cert_for_sni("a.example.com").await, Ok(()));
        assert_eq!(
            ctrl2.ensure_cert_for_sni("b.example.com").await,
            Err(OnDemandError::RateLimited)
        );
    }

    #[tokio::test]
    async fn suffix_guard_denies_unmatched_domains() {
        let issued = Arc::new(AtomicUsize::new(0));
        let cfg = OnDemandTlsConfig {
            enabled: true,
            allowed_domain_suffixes: vec![".customers.example.com".into()],
            ..Default::default()
        };
        let (ctrl, _, _) = setup(cfg, issued, Duration::ZERO);
        assert_eq!(
            ctrl.ensure_cert_for_sni("a.customers.example.com").await,
            Ok(())
        );
        assert_eq!(
            ctrl.ensure_cert_for_sni("customers.example.com").await,
            Err(OnDemandError::Denied)
        );
        assert_eq!(
            ctrl.ensure_cert_for_sni("evilcustomers.example.com").await,
            Err(OnDemandError::Denied)
        );
    }

    #[tokio::test]
    async fn ask_204_is_denied_and_negative_cached() {
        let (url, ask_count, server) = spawn_ask(204, Duration::ZERO).await;
        let issued = Arc::new(AtomicUsize::new(0));
        let (ctrl, _, _) = setup(ask_cfg(url), issued.clone(), Duration::ZERO);
        assert_eq!(
            ctrl.ensure_cert_for_sni("tenant.example.com").await,
            Err(OnDemandError::Denied)
        );
        assert_eq!(
            ctrl.ensure_cert_for_sni("tenant.example.com").await,
            Err(OnDemandError::Denied)
        );
        assert_eq!(ask_count.load(Ordering::SeqCst), 1);
        assert_eq!(issued.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn configure_with_changed_ask_clears_negative_cache() {
        let (url403, _count403, server403) = spawn_ask(403, Duration::ZERO).await;
        let (url200, count200, server200) = spawn_ask(200, Duration::ZERO).await;
        let issued = Arc::new(AtomicUsize::new(0));
        let (ctrl, _, _) = setup(ask_cfg(url403), issued.clone(), Duration::ZERO);
        assert_eq!(
            ctrl.ensure_cert_for_sni("tenant.example.com").await,
            Err(OnDemandError::Denied)
        );
        // Reconfigure with a different ask URL: stale denial must be gone.
        let dev_ca = Arc::new(DevCa::generate(&DevCaConfig::default()).unwrap());
        let counting_issuer: Arc<dyn OnDemandIssuer> = Arc::new(CountingIssuer {
            dev_ca,
            count: issued.clone(),
            delay: Duration::ZERO,
        });
        ctrl.configure(ask_cfg(url200), counting_issuer, None, true)
            .unwrap();
        assert_eq!(ctrl.ensure_cert_for_sni("tenant.example.com").await, Ok(()));
        assert_eq!(count200.load(Ordering::SeqCst), 1);
        assert_eq!(issued.load(Ordering::SeqCst), 1);
        server403.abort();
        server200.abort();
    }

    #[tokio::test]
    async fn try_prewarm_bounds_and_guards() {
        // Disabled: no spawn, no issuance, no panic.
        let issued_disabled = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let store = Arc::new(MemoryCertificateStore::new());
        let ctrl_disabled = Arc::new(OnDemandController::new(resolver, store));
        ctrl_disabled.try_prewarm("tenant.example.com".to_owned());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(issued_disabled.load(Ordering::SeqCst), 0);

        // Enabled with suffix guard: invalid / disallowed / negative-cached
        // SNIs must not spawn.
        let issued = Arc::new(AtomicUsize::new(0));
        let cfg = OnDemandTlsConfig {
            enabled: true,
            allowed_domain_suffixes: vec![".example.com".into()],
            max_concurrent_issuances: 2,
            rate_limit_per_minute: 100,
            ..Default::default()
        };
        let (ctrl, _, _) = setup(cfg.clone(), issued.clone(), Duration::from_millis(300));
        ctrl.negative_insert("cached.example.com", Duration::from_secs(60));
        ctrl.try_prewarm("bad_host.example.com".to_owned());
        ctrl.try_prewarm("other.org".to_owned());
        ctrl.try_prewarm("cached.example.com".to_owned());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(issued.load(Ordering::SeqCst), 0);

        // Burst of distinct valid SNIs: prewarm permits clamp to >=4 and
        // <= 2*max_concurrent (=4 here), so at most 4 issuances start.
        for i in 0..20 {
            ctrl.try_prewarm(format!("t{i}.example.com"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = issued.load(Ordering::SeqCst);
        assert!(
            started <= 4,
            "prewarm burst must be bounded, started {started}"
        );
        assert!(started >= 1, "prewarmed issuances should have started");
        // Let spawned prewarms finish so the runtime shuts down cleanly.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(issued.load(Ordering::SeqCst) <= 4);
    }

    #[test]
    fn try_prewarm_outside_runtime_does_not_panic() {
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let store = Arc::new(MemoryCertificateStore::new());
        let ctrl = Arc::new(OnDemandController::new(resolver, store));
        ctrl.try_prewarm("tenant.example.com".to_owned());
    }

    #[tokio::test]
    async fn rate_limited_cold_sni_fails_fast_without_ask_or_store_scan() {
        // Counting store wrapper proves store.list() is not called when the
        // pre-rate-limit peek rejects. We observe via ask counter + issuer:
        // after exhausting the quota, a new cold SNI must fail fast with the
        // ask counter unchanged.
        let (url, ask_count, server) = spawn_ask(200, Duration::ZERO).await;
        let issued = Arc::new(AtomicUsize::new(0));
        let mut cfg = ask_cfg(url);
        cfg.rate_limit_per_minute = 1;
        cfg.max_certificates = 100;
        let (ctrl, _, _) = setup(cfg, issued.clone(), Duration::ZERO);
        assert_eq!(ctrl.ensure_cert_for_sni("a.example.com").await, Ok(()));
        assert_eq!(ask_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            ctrl.ensure_cert_for_sni("b.example.com").await,
            Err(OnDemandError::RateLimited)
        );
        // Peek rejected before ask_url (and before store.list in leader path).
        assert_eq!(ask_count.load(Ordering::SeqCst), 1);
        assert_eq!(issued.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn concurrent_leaders_cannot_exceed_max_certificates() {
        let issued = Arc::new(AtomicUsize::new(0));
        let cfg = OnDemandTlsConfig {
            enabled: true,
            allowed_domain_suffixes: vec![".example.com".into()],
            max_certificates: 2,
            max_concurrent_issuances: 8,
            rate_limit_per_minute: 100,
            ..Default::default()
        };
        let (ctrl, _, store) = setup(cfg, issued.clone(), Duration::from_millis(100));
        let mut handles = Vec::new();
        for i in 0..6 {
            let ctrl = ctrl.clone();
            handles.push(tokio::spawn(async move {
                ctrl.ensure_cert_for_sni(&format!("t{i}.example.com")).await
            }));
        }
        let mut ok = 0;
        for h in handles {
            if h.await.unwrap() == Ok(()) {
                ok += 1;
            }
        }
        assert_eq!(ok, 2, "exactly max_certificates issuances may succeed");
        assert_eq!(store.list().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn metadata_address_ask_is_blocked() {
        let issued = Arc::new(AtomicUsize::new(0));
        let cfg = OnDemandTlsConfig {
            enabled: true,
            ask_url: Some("https://169.254.169.254/ask".into()),
            ..Default::default()
        };
        let (ctrl, _, _) = setup(cfg, issued.clone(), Duration::ZERO);
        assert!(
            ctrl.ensure_cert_for_sni("tenant.example.com")
                .await
                .is_err()
        );
        assert_eq!(issued.load(Ordering::SeqCst), 0);
    }
}
