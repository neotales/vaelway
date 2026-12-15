//! Lock-free SNI/ALPN certificate resolver and server/upstream TLS config builders.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use vaelway_core::config::{StaticCertEntry, TlsConfig, TlsVersion, UpstreamTlsConfig};
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{CertSource, CertStoreEvent, CertificateStore, StoredCertificate};

use crate::store::parse_cert_metadata;

const TLS13_AND_12: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Non-blocking cold-SNI prewarm hook invoked on resolver misses.
pub type PrewarmHook = Arc<dyn Fn(String) + Send + Sync>;

/// ALPN protocol identifier for ACME TLS-ALPN-01 (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Returns `true` when `acme-tls/1` is the *sole* offered ALPN (RFC 8737 §3).
///
/// A client offering `["acme-tls/1", "h2"]` is not a TLS-ALPN-01 challenge
/// client and must not bypass ordinary certificate resolution/issuance.
#[must_use]
pub fn is_sole_acme_tls_alpn<'a>(mut alpns: impl Iterator<Item = &'a [u8]>) -> bool {
    alpns.next() == Some(ACME_TLS_ALPN) && alpns.next().is_none()
}

#[derive(Clone, Default)]
struct CertTable {
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: HashMap<String, Arc<CertifiedKey>>,
    fallback: Option<Arc<CertifiedKey>>,
    alpn_challenges: HashMap<String, Arc<CertifiedKey>>,
}

/// Lock-free [`ResolvesServerCert`] implementation backed by [`ArcSwap`].
///
/// Resolution priority on TLS `ClientHello`:
/// 1. If `acme-tls/1` is the sole offered ALPN, look up `server_name` strictly in `alpn_challenges`
///    (never falls back to regular certificates).
/// 2. Exact lowercase SNI hostname match.
/// 3. Single-label RFC 6125 wildcard match (`*.example.com` matches `a.example.com`, not `a.b.example.com`).
/// 4. Optional fallback default certificate.
pub struct DynamicCertResolver {
    table: ArcSwap<CertTable>,
    provider: Arc<CryptoProvider>,
    write_lock: Mutex<()>,
    prewarm_hook: Mutex<Option<PrewarmHook>>,
}

impl fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let table = self.table.load();
        f.debug_struct("DynamicCertResolver")
            .field("exact_count", &table.exact.len())
            .field("wildcard_count", &table.wildcards.len())
            .field("has_fallback", &table.fallback.is_some())
            .field("alpn_challenges_count", &table.alpn_challenges.len())
            .finish_non_exhaustive()
    }
}

impl Default for DynamicCertResolver {
    fn default() -> Self {
        Self::new_ring()
    }
}

impl DynamicCertResolver {
    /// Installs an already parsed certificate table in one swap, preserving live ACME challenges.
    pub fn install_prepared_certificates(&self, prepared: &Self) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut table = (**prepared.table.load()).clone();
        table
            .alpn_challenges
            .clone_from(&self.table.load().alpn_challenges);
        self.table.store(Arc::new(table));
    }

    /// Creates an empty resolver using an explicit `CryptoProvider`.
    pub fn new(provider: Arc<CryptoProvider>) -> Self {
        Self {
            table: ArcSwap::from_pointee(CertTable::default()),
            provider,
            write_lock: Mutex::new(()),
            prewarm_hook: Mutex::new(None),
        }
    }

    /// Creates an empty resolver configured with `rustls::crypto::ring::default_provider()`.
    pub fn new_ring() -> Self {
        Self::new(ring_provider())
    }

    /// Returns the `CryptoProvider` used by this resolver.
    pub fn provider(&self) -> &Arc<CryptoProvider> {
        &self.provider
    }

    /// Installs an optional non-blocking cold-SNI prewarm hook invoked when
    /// [`ResolvesServerCert::resolve`] misses (e.g. a cold QUIC SNI while
    /// TCP HTTPS clients fall back and warm the cache in the background).
    pub fn set_prewarm_hook(&self, hook: Option<PrewarmHook>) {
        *self
            .prewarm_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    /// Parses and inserts (or replaces) a [`StoredCertificate`] for all of its SAN domains.
    pub fn upsert_cert(&self, cert: &StoredCertificate) -> Result<(), VaelwayError> {
        let certified_key =
            certified_key_from_pem(&cert.cert_chain_pem, &cert.private_key_pem, &self.provider)?;
        let domains = if cert.metadata.domains.is_empty() {
            vec![cert.metadata.id.clone()]
        } else {
            cert.metadata.domains.clone()
        };

        let _guard = self.write_lock.lock().map_err(|_| {
            VaelwayError::Tls("certificate resolver write lock poisoned".to_owned())
        })?;
        let mut next = (**self.table.load()).clone();
        insert_domains(&mut next, &domains, &certified_key);
        self.table.store(Arc::new(next));
        Ok(())
    }

    /// Removes exact and wildcard entries for `domains` from the active routing table.
    pub fn remove_domains(&self, domains: &[String]) -> Result<(), VaelwayError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            VaelwayError::Tls("certificate resolver write lock poisoned".to_owned())
        })?;
        let mut next = (**self.table.load()).clone();
        for domain in domains {
            let lower = domain.to_ascii_lowercase();
            if let Some(parent) = lower.strip_prefix("*.") {
                next.wildcards.remove(parent);
            } else {
                next.exact.remove(&lower);
            }
        }
        self.table.store(Arc::new(next));
        Ok(())
    }

    /// Returns `true` when an exact or single-label wildcard certificate
    /// covers `sni` (lock-free). The fallback certificate never counts as a hit.
    #[must_use]
    pub fn has_cert_for_sni(&self, sni: &str) -> bool {
        let table = self.table.load();
        let name = sni.trim_end_matches('.').to_ascii_lowercase();
        if table.exact.contains_key(&name) {
            return true;
        }
        if let Some((label, parent)) = name.split_once('.')
            && !label.is_empty()
            && table.wildcards.contains_key(parent)
        {
            return true;
        }
        false
    }

    /// Returns `true` when an `acme-tls/1` challenge certificate is installed for `sni`.
    #[must_use]
    pub fn has_alpn_challenge(&self, sni: &str) -> bool {
        let name = sni.trim_end_matches('.').to_ascii_lowercase();
        self.table.load().alpn_challenges.contains_key(&name)
    }

    /// Returns the current fallback certificate, if any.
    pub fn fallback_cert(&self) -> Option<Arc<CertifiedKey>> {
        self.table.load().fallback.clone()
    }

    /// Sets or clears the fallback certificate used when no SNI match is found.
    pub fn set_fallback(&self, cert: Option<Arc<CertifiedKey>>) -> Result<(), VaelwayError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            VaelwayError::Tls("certificate resolver write lock poisoned".to_owned())
        })?;
        let mut next = (**self.table.load()).clone();
        next.fallback = cert;
        self.table.store(Arc::new(next));
        Ok(())
    }

    /// Parses a [`StoredCertificate`] and installs it as the fallback certificate.
    pub fn set_fallback_from_stored(&self, cert: &StoredCertificate) -> Result<(), VaelwayError> {
        let certified_key =
            certified_key_from_pem(&cert.cert_chain_pem, &cert.private_key_pem, &self.provider)?;
        self.set_fallback(Some(certified_key))
    }

    /// Installs an ephemeral `acme-tls/1` challenge certificate for `domain`.
    ///
    /// Uses [`CertifiedKey::new`] directly instead of [`CertifiedKey::from_der`] because
    /// `rustls-webpki`'s key-match check rejects RFC 8737's unknown critical
    /// `id-pe-acmeIdentifier` extension (`UnsupportedCriticalExtension`).
    pub fn upsert_alpn_challenge(
        &self,
        domain: &str,
        cert_chain_pem: &str,
        private_key_pem: &str,
    ) -> Result<(), VaelwayError> {
        let certs = parse_certs_pem(cert_chain_pem)?;
        let key_der = parse_private_key_pem(private_key_pem)?;
        let signing_key = self
            .provider
            .key_provider
            .load_private_key(key_der)
            .map_err(|err| {
                VaelwayError::Tls(format!("invalid TLS-ALPN-01 challenge private key: {err}"))
            })?;
        let certified_key = Arc::new(CertifiedKey::new(certs, signing_key));
        let key_domain = domain.to_ascii_lowercase();

        let _guard = self.write_lock.lock().map_err(|_| {
            VaelwayError::Tls("certificate resolver write lock poisoned".to_owned())
        })?;
        let mut next = (**self.table.load()).clone();
        next.alpn_challenges.insert(key_domain, certified_key);
        self.table.store(Arc::new(next));
        Ok(())
    }

    /// Removes any active `acme-tls/1` challenge certificate for `domain`.
    pub fn remove_alpn_challenge(&self, domain: &str) {
        let key_domain = domain.to_ascii_lowercase();
        if let Ok(_guard) = self.write_lock.lock() {
            let mut next = (**self.table.load()).clone();
            next.alpn_challenges.remove(&key_domain);
            self.table.store(Arc::new(next));
        }
    }

    /// Rebuilds exact and wildcard certificate maps from all certificates currently in `store`.
    ///
    /// Preserves any existing `fallback` and active `alpn_challenges`.
    pub async fn sync_from_store(
        &self,
        store: &dyn CertificateStore,
    ) -> Result<usize, VaelwayError> {
        let metas = store.list().await?;
        let mut loaded = Vec::with_capacity(metas.len());
        for meta in metas {
            if let Some(cert) = store.get(&meta.id).await? {
                let certified_key = certified_key_from_pem(
                    &cert.cert_chain_pem,
                    &cert.private_key_pem,
                    &self.provider,
                )?;
                let domains = if cert.metadata.domains.is_empty() {
                    vec![cert.metadata.id]
                } else {
                    cert.metadata.domains
                };
                loaded.push((domains, certified_key));
            }
        }

        let count = loaded.len();
        let _guard = self.write_lock.lock().map_err(|_| {
            VaelwayError::Tls("certificate resolver write lock poisoned".to_owned())
        })?;
        let current = self.table.load();
        let mut next = CertTable {
            exact: HashMap::new(),
            wildcards: HashMap::new(),
            fallback: current.fallback.clone(),
            alpn_challenges: current.alpn_challenges.clone(),
        };
        for (domains, key) in loaded {
            insert_domains(&mut next, &domains, &key);
        }
        self.table.store(Arc::new(next));
        Ok(count)
    }

    /// Loads static PEM certificate entries from disk into the resolver.
    pub fn load_static_certs(&self, entries: &[StaticCertEntry]) -> Result<usize, VaelwayError> {
        let mut loaded = Vec::with_capacity(entries.len());
        for entry in entries {
            let cert_pem = fs::read_to_string(&entry.cert_pem)?;
            let key_pem = zeroize::Zeroizing::new(fs::read_to_string(&entry.key_pem)?);
            let certified_key = certified_key_from_pem(&cert_pem, &key_pem, &self.provider)?;
            let domains = if entry.domains.is_empty() {
                let meta = parse_cert_metadata("static", &cert_pem, CertSource::Static, false)?;
                meta.domains
            } else {
                entry.domains.clone()
            };
            loaded.push((domains, certified_key));
        }

        let count = loaded.len();
        let _guard = self.write_lock.lock().map_err(|_| {
            VaelwayError::Tls("certificate resolver write lock poisoned".to_owned())
        })?;
        let mut next = (**self.table.load()).clone();
        for (domains, key) in loaded {
            insert_domains(&mut next, &domains, &key);
        }
        self.table.store(Arc::new(next));
        Ok(count)
    }

    /// Spawns a background task subscribing to `store` events and keeping the resolver in sync.
    pub fn spawn_store_sync(self: &Arc<Self>, store: Arc<dyn CertificateStore>) -> JoinHandle<()> {
        let resolver = Arc::clone(self);
        let mut rx = store.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(CertStoreEvent::Upserted(meta)) => match store.get(&meta.id).await {
                        Ok(Some(cert)) => {
                            if let Err(err) = resolver.upsert_cert(&cert) {
                                tracing::warn!(
                                    cert_id = %meta.id,
                                    error = %err,
                                    "failed to hot-swap upserted certificate into resolver"
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            tracing::warn!(
                                cert_id = %meta.id,
                                error = %err,
                                "failed to read upserted certificate from store"
                            );
                        }
                    },
                    Ok(CertStoreEvent::Deleted { id }) => {
                        if let Err(err) = resolver.sync_from_store(store.as_ref()).await {
                            tracing::warn!(
                                cert_id = %id,
                                error = %err,
                                "failed to resync resolver after certificate deletion"
                            );
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "certificate store event subscriber lagged; performing full resync"
                        );
                        if let Err(err) = resolver.sync_from_store(store.as_ref()).await {
                            tracing::warn!(error = %err, "failed to resync certificate resolver");
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    /// Builds a [`rustls::ServerConfig`] backed by this resolver for L7 HTTPS listeners.
    ///
    /// Configures ALPN protocols `["h2", "http/1.1"]`, plus `"acme-tls/1"` when `include_acme_alpn`
    /// is `true`.
    pub fn build_server_config(
        self: &Arc<Self>,
        tls_cfg: &TlsConfig,
        include_acme_alpn: bool,
    ) -> Result<Arc<ServerConfig>, VaelwayError> {
        let mut alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        if include_acme_alpn {
            alpn.push(ACME_TLS_ALPN.to_vec());
        }
        self.build_server_config_with_alpn(tls_cfg, alpn)
    }

    /// Builds a QUIC [`quinn::crypto::rustls::QuicServerConfig`] for HTTP/3.
    ///
    /// Enforces TLS 1.3 only (QUIC requirement), ALPN `h3`, the `ring`
    /// provider, and any configured mTLS client verifier. 0-RTT early data
    /// is disabled unless `enable_0rtt` is set (replay risk).
    pub fn build_quic_server_config(
        self: &Arc<Self>,
        tls_cfg: &TlsConfig,
        enable_0rtt: bool,
    ) -> Result<quinn::crypto::rustls::QuicServerConfig, VaelwayError> {
        let mut cfg = self.build_server_config_inner(tls_cfg, vec![b"h3".to_vec()], TLS13_ONLY)?;
        Arc::make_mut(&mut cfg).max_early_data_size = if enable_0rtt { u32::MAX } else { 0 };
        quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
            .map_err(|err| VaelwayError::Tls(format!("invalid QUIC server config: {err}")))
    }

    /// Builds a [`rustls::ServerConfig`] with custom ALPN protocol lists (e.g. for L4 TLS listeners).
    pub fn build_server_config_with_alpn(
        self: &Arc<Self>,
        tls_cfg: &TlsConfig,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>, VaelwayError> {
        let versions = match tls_cfg.min_version {
            TlsVersion::Tls12 => TLS13_AND_12,
            TlsVersion::Tls13 => TLS13_ONLY,
        };
        self.build_server_config_inner(tls_cfg, alpn_protocols, versions)
    }

    fn build_server_config_inner(
        self: &Arc<Self>,
        tls_cfg: &TlsConfig,
        alpn_protocols: Vec<Vec<u8>>,
        versions: &'static [&'static rustls::SupportedProtocolVersion],
    ) -> Result<Arc<ServerConfig>, VaelwayError> {
        let builder = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(versions)
            .map_err(|err| VaelwayError::Tls(format!("invalid TLS protocol versions: {err}")))?;

        let builder = if let Some(ref client_ca_path) = tls_cfg.client_ca_pem {
            let roots = load_root_store_from_pem_file(client_ca_path)?;
            let mut verifier_builder = WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&self.provider),
            );
            if !tls_cfg.require_client_cert {
                verifier_builder = verifier_builder.allow_unauthenticated();
            }
            let verifier = verifier_builder.build().map_err(|err| {
                VaelwayError::Tls(format!("failed to build mTLS client verifier: {err}"))
            })?;
            builder.with_client_cert_verifier(verifier)
        } else if tls_cfg.require_client_cert {
            return Err(VaelwayError::Tls(
                "require_client_cert is true but tls.client_ca_pem is not configured".to_owned(),
            ));
        } else {
            builder.with_no_client_auth()
        };

        let mut cfg = builder.with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(cfg))
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let table = self.table.load();
        let is_acme_tls = client_hello.alpn().is_some_and(is_sole_acme_tls_alpn);
        let sni = client_hello.server_name().map(str::to_ascii_lowercase);

        if is_acme_tls {
            return sni
                .as_deref()
                .and_then(|name| table.alpn_challenges.get(name).cloned());
        }

        if let Some(ref name) = sni {
            if let Some(cert) = table.exact.get(name) {
                return Some(Arc::clone(cert));
            }
            if let Some((label, parent)) = name.split_once('.')
                && !label.is_empty()
                && let Some(cert) = table.wildcards.get(parent)
            {
                return Some(Arc::clone(cert));
            }
        }

        // Cold-SNI miss: notify prewarm before serving fallback so background
        // issuance can warm the cache even when a fallback cert exists.
        if let Some(name) = sni.clone() {
            let hook = self
                .prewarm_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook(name);
            }
        }
        table.fallback.clone()
    }
}

fn insert_domains(table: &mut CertTable, domains: &[String], key: &Arc<CertifiedKey>) {
    for domain in domains {
        let lower = domain.to_ascii_lowercase();
        if let Some(parent) = lower.strip_prefix("*.") {
            if !parent.is_empty() {
                table.wildcards.insert(parent.to_owned(), Arc::clone(key));
            }
        } else if !lower.is_empty() {
            table.exact.insert(lower, Arc::clone(key));
        }
    }
}

/// Converts a PEM certificate chain and PKCS#8 private key into a `rustls::sign::CertifiedKey`.
pub fn certified_key_from_pem(
    cert_chain_pem: &str,
    private_key_pem: &str,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, VaelwayError> {
    let certs = parse_certs_pem(cert_chain_pem)?;
    let key = parse_private_key_pem(private_key_pem)?;
    let certified_key = CertifiedKey::from_der(certs, key, provider)
        .map_err(|err| VaelwayError::Tls(format!("invalid certificate/key pair: {err}")))?;
    Ok(Arc::new(certified_key))
}

/// Builds an upstream [`rustls::ClientConfig`] using `rustls::crypto::ring::default_provider()`.
pub fn build_upstream_tls_config(
    cfg: &UpstreamTlsConfig,
) -> Result<Arc<ClientConfig>, VaelwayError> {
    build_upstream_tls_config_with_provider(cfg, ring_provider())
}

/// Builds a protocol-specific upstream TLS configuration (e.g. PG17 `postgresql`).
pub fn build_upstream_tls_config_with_alpn(
    cfg: &UpstreamTlsConfig,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, VaelwayError> {
    let mut config = build_upstream_tls_config(cfg)?;
    Arc::make_mut(&mut config).alpn_protocols = alpn_protocols;
    Ok(config)
}

#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds an upstream [`rustls::ClientConfig`] using an explicit `CryptoProvider`.
///
/// Loads `webpki-roots`, native platform roots (`rustls-native-certs`), optional custom CA PEM,
/// optional client mTLS keypair, and optional `insecure_skip_verify` (for dev/testing only).
pub fn build_upstream_tls_config_with_provider(
    cfg: &UpstreamTlsConfig,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ClientConfig>, VaelwayError> {
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| VaelwayError::Tls(format!("invalid client TLS protocol versions: {err}")))?;

    let builder = if cfg.insecure_skip_verify {
        tracing::warn!(
            server_name = ?cfg.server_name,
            "upstream TLS certificate verification disabled (insecure_skip_verify = true)"
        );
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerify::new(provider)))
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let native_res = rustls_native_certs::load_native_certs();
        if !native_res.errors.is_empty() {
            tracing::debug!(
                error_count = native_res.errors.len(),
                "non-fatal errors loading some native root certificates"
            );
        }
        let (_added, _ignored) = roots.add_parsable_certificates(native_res.certs);

        if let Some(ref ca_path) = cfg.ca_pem {
            let ca_pem = fs::read_to_string(ca_path)?;
            let ca_certs = parse_certs_pem(&ca_pem)?;
            let (added, _) = roots.add_parsable_certificates(ca_certs);
            if added == 0 {
                return Err(VaelwayError::Tls(format!(
                    "no valid CA certificates found in {}",
                    ca_path.display()
                )));
            }
        }

        builder.with_root_certificates(roots)
    };

    let mut client_cfg = match (&cfg.client_cert_pem, &cfg.client_key_pem) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = fs::read_to_string(cert_path)?;
            let key_pem = zeroize::Zeroizing::new(fs::read_to_string(key_path)?);
            let certs = parse_certs_pem(&cert_pem)?;
            let key = parse_private_key_pem(&key_pem)?;
            builder.with_client_auth_cert(certs, key).map_err(|err| {
                VaelwayError::Tls(format!("invalid upstream mTLS client cert: {err}"))
            })?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(VaelwayError::Tls(
                "upstream mTLS requires both client_cert_pem and client_key_pem".to_owned(),
            ));
        }
    };

    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(client_cfg))
}

pub(crate) fn parse_certs_pem(pem_str: &str) -> Result<Vec<CertificateDer<'static>>, VaelwayError> {
    let mut reader = BufReader::new(pem_str.as_bytes());
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item
            .map_err(|err| VaelwayError::Tls(format!("failed to decode PEM certificate: {err}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(VaelwayError::Tls(
            "PEM input contains zero certificates".to_owned(),
        ));
    }
    Ok(certs)
}

pub(crate) fn parse_private_key_pem(pem_str: &str) -> Result<PrivateKeyDer<'static>, VaelwayError> {
    let mut reader = BufReader::new(pem_str.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|err| VaelwayError::Tls(format!("failed to decode PEM private key: {err}")))?
        .ok_or_else(|| VaelwayError::Tls("PEM input contains no private key".to_owned()))
}

fn load_root_store_from_pem_file(path: &Path) -> Result<RootCertStore, VaelwayError> {
    let pem_str = fs::read_to_string(path)?;
    let certs = parse_certs_pem(&pem_str)?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(VaelwayError::Tls(format!(
            "no valid certificates found in {}",
            path.display()
        )));
    }
    Ok(roots)
}

#[derive(Debug)]
struct InsecureSkipVerify {
    provider: Arc<CryptoProvider>,
}

impl InsecureSkipVerify {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for InsecureSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;
    use crate::dev_ca::DevCa;

    async fn tls_probe(
        addr: std::net::SocketAddr,
        sni: &str,
        alpn: Vec<Vec<u8>>,
        ca_pem: Option<&str>,
    ) -> Result<(), String> {
        let provider = ring_provider();
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?;
        let mut client_cfg = if let Some(pem) = ca_pem {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(parse_certs_pem(pem).map_err(|e| e.to_string())?);
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureSkipVerify::new(provider)))
                .with_no_client_auth()
        };
        client_cfg.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let server_name = ServerName::try_from(sni.to_owned()).map_err(|e| e.to_string())?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| e.to_string())?;
        tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn spawn_echo_tls_server(
        resolver: Arc<DynamicCertResolver>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let server_cfg = resolver
            .build_server_config(&TlsConfig::default(), true)
            .expect("server config");
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let mut buf = [0_u8; 4];
                        if tls.read_exact(&mut buf).await.is_ok() {
                            let _ = tls.write_all(b"pong").await;
                        }
                    }
                });
            }
        });
        (addr, server_task)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // One live server exercises the complete certificate selection matrix.
    async fn resolver_exact_wildcard_fallback_and_acme_alpn_isolation() {
        let resolver = Arc::new(DynamicCertResolver::new_ring());

        let exact_cert =
            DevCa::generate_self_signed(&["api.example.com".to_owned()], 30).expect("exact cert");
        let wildcard_cert =
            DevCa::generate_self_signed(&["*.example.com".to_owned()], 30).expect("wildcard cert");
        let fallback_cert =
            DevCa::generate_self_signed(&["fallback.local".to_owned()], 30).expect("fallback cert");

        resolver.upsert_cert(&exact_cert).expect("upsert exact");
        resolver
            .upsert_cert(&wildcard_cert)
            .expect("upsert wildcard");
        resolver
            .set_fallback_from_stored(&fallback_cert)
            .expect("set fallback");

        let (addr, server_task) = spawn_echo_tls_server(Arc::clone(&resolver)).await;

        // 1. Exact SNI match verifies against exact_cert
        assert!(
            tls_probe(
                addr,
                "api.example.com",
                vec![b"http/1.1".to_vec()],
                Some(&exact_cert.cert_chain_pem),
            )
            .await
            .is_ok()
        );

        // 2. Single-label wildcard matches a.example.com
        assert!(
            tls_probe(
                addr,
                "a.example.com",
                vec![b"http/1.1".to_vec()],
                Some(&wildcard_cert.cert_chain_pem),
            )
            .await
            .is_ok()
        );

        // 3. Multi-label a.b.example.com MUST NOT match *.example.com (falls back to fallback_cert)
        assert!(
            tls_probe(
                addr,
                "a.b.example.com",
                vec![b"http/1.1".to_vec()],
                Some(&wildcard_cert.cert_chain_pem),
            )
            .await
            .is_err()
        );
        // With fallback_cert skipped hostname verification or unknown SNI -> fallback_cert is served
        assert!(
            tls_probe(addr, "unknown.local", vec![b"http/1.1".to_vec()], None)
                .await
                .is_ok()
        );

        // 4. acme-tls/1 ALPN MUST NOT fall back to regular or fallback cert when no challenge is installed
        assert!(
            tls_probe(addr, "api.example.com", vec![ACME_TLS_ALPN.to_vec()], None)
                .await
                .is_err()
        );

        // Install acme-tls/1 challenge cert for api.example.com -> succeeds ONLY for api.example.com
        let challenge_cert = DevCa::generate_self_signed(&["api.example.com".to_owned()], 1)
            .expect("challenge cert");
        resolver
            .upsert_alpn_challenge(
                "api.example.com",
                &challenge_cert.cert_chain_pem,
                &challenge_cert.private_key_pem,
            )
            .expect("upsert alpn challenge");
        for alpns in [
            vec![b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()],
            vec![ACME_TLS_ALPN.to_vec(), b"http/1.1".to_vec()],
            vec![
                ACME_TLS_ALPN.to_vec(),
                ACME_TLS_ALPN.to_vec(),
                b"http/1.1".to_vec(),
            ],
        ] {
            assert!(
                tls_probe(
                    addr,
                    "api.example.com",
                    alpns,
                    Some(&exact_cert.cert_chain_pem)
                )
                .await
                .is_ok()
            );
        }
        assert!(
            tls_probe(
                addr,
                "api.example.com",
                vec![ACME_TLS_ALPN.to_vec()],
                Some(&challenge_cert.cert_chain_pem),
            )
            .await
            .is_ok()
        );

        // Removing alpn challenge isolates again
        resolver.remove_alpn_challenge("api.example.com");
        assert!(
            tls_probe(addr, "api.example.com", vec![ACME_TLS_ALPN.to_vec()], None)
                .await
                .is_err()
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn prewarm_hook_invoked_even_when_fallback_present() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let fallback = DevCa::generate_self_signed(&["fallback.local".to_owned()], 30).unwrap();
        resolver.set_fallback_from_stored(&fallback).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        resolver.set_prewarm_hook(Some(Arc::new(move |sni| {
            assert_eq!(sni, "cold.example.com");
            calls_clone.fetch_add(1, AtomicOrdering::SeqCst);
        })));
        let (addr, server_task) = spawn_echo_tls_server(Arc::clone(&resolver)).await;
        assert!(
            tls_probe(addr, "cold.example.com", vec![b"http/1.1".to_vec()], None)
                .await
                .is_ok()
        );
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
        server_task.abort();
    }

    #[tokio::test]
    async fn postgres_direct_tls_negotiates_postgresql_on_both_sides() {
        let resolver = Arc::new(DynamicCertResolver::new_ring());
        let cert = DevCa::generate_self_signed(&["db.example.com".to_owned()], 30).unwrap();
        resolver.upsert_cert(&cert).unwrap();
        let server = resolver
            .build_server_config_with_alpn(&TlsConfig::default(), vec![b"postgresql".to_vec()])
            .unwrap();
        let client = build_upstream_tls_config_with_alpn(
            &UpstreamTlsConfig {
                insecure_skip_verify: true,
                ..Default::default()
            },
            vec![b"postgresql".to_vec()],
        )
        .unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let acceptor = TlsAcceptor::from(server);
        let connector = TlsConnector::from(client);
        let (server, client) = tokio::join!(
            acceptor.accept(a),
            connector.connect(ServerName::try_from("db.example.com").unwrap(), b),
        );
        assert_eq!(
            server.unwrap().get_ref().1.alpn_protocol(),
            Some(b"postgresql".as_slice())
        );
        assert_eq!(
            client.unwrap().get_ref().1.alpn_protocol(),
            Some(b"postgresql".as_slice())
        );
    }
}
