//! Certificate persistence stores, X.509 metadata extraction, and the Vaelguard seam.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use neotales_age::{
    AgeFile, AgeIdentity, AgeKey, AgeRecipient, parse_identities, parse_recipients,
};
use time::OffsetDateTime;
use tokio::sync::{RwLock, broadcast};
use vaelway_core::config::CertStoreConfig;
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{
    CertMetadata, CertSource, CertStoreEvent, CertificateStore, ProviderHealth, StoredCertificate,
    VaelguardStore,
};
use x509_parser::extensions::GeneralName;
use zeroize::Zeroizing;

const EVENT_CHANNEL_CAPACITY: usize = 64;

/// Parses X.509 metadata from a PEM certificate chain.
///
/// Extracts Subject Alternative Names (DNS and IP entries, falling back to Subject CN if SANs
/// are absent), issuer distinguished name, lowercase hex serial number, and validity window.
pub fn parse_cert_metadata(
    id: impl Into<String>,
    cert_chain_pem: &str,
    source: CertSource,
    encrypted_at_rest: bool,
) -> Result<CertMetadata, VaelwayError> {
    let mut reader = BufReader::new(cert_chain_pem.as_bytes());
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|err| {
            VaelwayError::Tls(format!("failed to parse PEM certificate block: {err}"))
        })?;
        certs.push(cert);
    }
    let leaf_der = certs
        .first()
        .ok_or_else(|| VaelwayError::Tls("certificate PEM chain is empty".to_owned()))?;

    let (_, x509) = x509_parser::parse_x509_certificate(leaf_der.as_ref())
        .map_err(|err| VaelwayError::Tls(format!("failed to parse X.509 certificate: {err}")))?;

    let mut domains = Vec::new();
    if let Ok(Some(san)) = x509.subject_alternative_name() {
        for name in &san.value.general_names {
            let entry = match name {
                GeneralName::DNSName(dns) => Some(dns.to_ascii_lowercase()),
                GeneralName::IPAddress(bytes) => ip_from_san_bytes(bytes),
                _ => None,
            };
            if let Some(domain) = entry
                && !domains.contains(&domain)
            {
                domains.push(domain);
            }
        }
    }

    if domains.is_empty() {
        for cn in x509.subject().iter_common_name() {
            if let Ok(name) = cn.as_str() {
                let lower = name.to_ascii_lowercase();
                if !domains.contains(&lower) {
                    domains.push(lower);
                }
            }
        }
    }

    let issuer = x509.issuer().to_string();
    let serial_hex = x509.raw_serial().iter().fold(
        String::with_capacity(x509.raw_serial().len() * 2),
        |mut acc, byte| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{byte:02x}");
            acc
        },
    );

    let not_before = OffsetDateTime::from_unix_timestamp(x509.validity().not_before.timestamp())
        .map_err(|err| VaelwayError::Tls(format!("invalid certificate not_before: {err}")))?;
    let not_after = OffsetDateTime::from_unix_timestamp(x509.validity().not_after.timestamp())
        .map_err(|err| VaelwayError::Tls(format!("invalid certificate not_after: {err}")))?;

    Ok(CertMetadata {
        id: id.into(),
        domains,
        issuer,
        not_before,
        not_after,
        serial_hex,
        source,
        encrypted_at_rest,
    })
}

fn ip_from_san_bytes(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => {
            let octets: [u8; 4] = bytes.try_into().ok()?;
            Some(Ipv4Addr::from(octets).to_string())
        }
        16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(Ipv6Addr::from(octets).to_string())
        }
        _ => None,
    }
}

/// Checks whether a stored certificate matches a domain query (exact or RFC 6125 single-label wildcard).
pub(crate) fn cert_matches_domain(domains: &[String], query: &str) -> bool {
    let query_lower = query.to_ascii_lowercase();
    if domains.iter().any(|d| d.eq_ignore_ascii_case(&query_lower)) {
        return true;
    }
    if let Some((label, parent)) = query_lower.split_once('.')
        && !label.is_empty()
    {
        let wildcard = format!("*.{parent}");
        return domains.iter().any(|d| d.eq_ignore_ascii_case(&wildcard));
    }
    false
}

/// Ephemeral in-memory [`CertificateStore`] backed by a `RwLock<BTreeMap>` and broadcast channel.
pub struct MemoryCertificateStore {
    certs: RwLock<BTreeMap<String, StoredCertificate>>,
    events: broadcast::Sender<CertStoreEvent>,
}

impl fmt::Debug for MemoryCertificateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryCertificateStore")
            .finish_non_exhaustive()
    }
}

impl Default for MemoryCertificateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCertificateStore {
    /// Creates an empty in-memory certificate store.
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            certs: RwLock::new(BTreeMap::new()),
            events,
        }
    }
}

#[async_trait::async_trait]
impl CertificateStore for MemoryCertificateStore {
    async fn get(&self, domain_or_id: &str) -> Result<Option<StoredCertificate>, VaelwayError> {
        let guard = self.certs.read().await;
        if let Some(exact) = guard.get(domain_or_id) {
            return Ok(Some(exact.clone()));
        }
        let lower = domain_or_id.to_ascii_lowercase();
        if let Some(by_exact_domain) = guard.values().find(|c| {
            c.metadata
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&lower))
        }) {
            return Ok(Some(by_exact_domain.clone()));
        }
        Ok(guard
            .values()
            .find(|c| cert_matches_domain(&c.metadata.domains, domain_or_id))
            .cloned())
    }

    async fn put(&self, cert: StoredCertificate) -> Result<CertMetadata, VaelwayError> {
        let meta = cert.metadata.clone();
        let id = meta.id.clone();
        self.certs.write().await.insert(id, cert);
        let _ = self.events.send(CertStoreEvent::Upserted(meta.clone()));
        Ok(meta)
    }

    async fn delete(&self, domain_or_id: &str) -> Result<bool, VaelwayError> {
        let mut guard = self.certs.write().await;
        let removed_id = if guard.remove(domain_or_id).is_some() {
            Some(domain_or_id.to_owned())
        } else {
            let target_id = guard
                .iter()
                .find(|(_, c)| cert_matches_domain(&c.metadata.domains, domain_or_id))
                .map(|(id, _)| id.clone());
            target_id.and_then(|id| guard.remove(&id).map(|_| id))
        };
        drop(guard);

        if let Some(id) = removed_id {
            let _ = self.events.send(CertStoreEvent::Deleted { id });
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn list(&self) -> Result<Vec<CertMetadata>, VaelwayError> {
        let guard = self.certs.read().await;
        Ok(guard.values().map(|c| c.metadata.clone()).collect())
    }

    fn subscribe(&self) -> broadcast::Receiver<CertStoreEvent> {
        self.events.subscribe()
    }
}

/// Optional `neotales-age` configuration for encrypting private keys at rest in [`FileCertificateStore`].
#[derive(Clone, Default)]
pub struct AgeEncryptionConfig {
    /// Recipients encrypted to when writing `.key.age` files.
    pub recipients: Vec<AgeRecipient>,
    /// Identities used to decrypt `.key.age` files when reading.
    pub identities: Vec<AgeIdentity>,
}

impl fmt::Debug for AgeEncryptionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeEncryptionConfig")
            .field("recipients_count", &self.recipients.len())
            .field("identities_count", &self.identities.len())
            .finish()
    }
}

#[derive(Clone, Debug)]
struct StoredEntry {
    sanitized_id: String,
    metadata: CertMetadata,
}

/// Atomic filesystem [`CertificateStore`] with `0600` key permissions and optional `neotales-age` encryption at rest.
///
/// Each certificate is persisted under `<dir>` as:
/// - `<sanitized_id>.crt.pem`
/// - `<sanitized_id>.key.pem` (plaintext, mode `0600`) or `<sanitized_id>.key.age` (age-encrypted, mode `0600`)
/// - `<sanitized_id>.meta.json`
pub struct FileCertificateStore {
    dir: PathBuf,
    age: Option<AgeEncryptionConfig>,
    index: RwLock<BTreeMap<String, StoredEntry>>,
    events: broadcast::Sender<CertStoreEvent>,
}

impl fmt::Debug for FileCertificateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileCertificateStore")
            .field("dir", &self.dir)
            .field("age_enabled", &self.age.is_some())
            .finish_non_exhaustive()
    }
}

impl FileCertificateStore {
    /// Opens or creates a plain (unencrypted) certificate store in `dir`, loading any existing certificates.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, VaelwayError> {
        Self::open_with_age(dir, None)
    }

    /// Opens or creates a certificate store in `dir` with optional `neotales-age` at-rest encryption.
    pub fn open_with_age(
        dir: impl AsRef<Path>,
        age: Option<AgeEncryptionConfig>,
    ) -> Result<Self, VaelwayError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        if let Some(ref cfg) = age
            && cfg.recipients.is_empty()
        {
            return Err(VaelwayError::Tls(
                "age encryption enabled without any recipients".to_owned(),
            ));
        }

        let index = load_existing_entries(&dir)?;
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Ok(Self {
            dir,
            age,
            index: RwLock::new(index),
            events,
        })
    }

    /// Opens a [`FileCertificateStore`] from a declarative [`CertStoreConfig::File`].
    pub fn from_store_config(cfg: &CertStoreConfig) -> Result<Self, VaelwayError> {
        match cfg {
            CertStoreConfig::File {
                dir,
                age_encrypt,
                age_recipient,
                age_identity_file,
            } => {
                if !*age_encrypt {
                    return Self::open(dir);
                }

                fs::create_dir_all(dir)?;

                let identities = match age_identity_file {
                    Some(path) if path.exists() => {
                        let raw = Zeroizing::new(fs::read_to_string(path)?);
                        parse_identities(&raw).map_err(|err| {
                            VaelwayError::Tls(format!(
                                "failed to parse age identity file {}: {err}",
                                path.display()
                            ))
                        })?
                    }
                    Some(path) if age_recipient.is_none() => {
                        let key = AgeKey::generate().map_err(|err| {
                            VaelwayError::Tls(format!("failed to generate age key: {err}"))
                        })?;
                        let content = Zeroizing::new(format!(
                            "# created by vaelway\n# public key: {}\n{}\n",
                            key.public_key(),
                            key.private_key()
                        ));
                        write_atomic_file(path, content.as_bytes(), true)?;
                        vec![
                            AgeIdentity::from_private_key(key.private_key()).map_err(|err| {
                                VaelwayError::Tls(format!("invalid generated age key: {err}"))
                            })?,
                        ]
                    }
                    Some(_) => Vec::new(),
                    None => {
                        let default_key_path = dir.join(".age-identity.txt");
                        if default_key_path.exists() {
                            let raw = Zeroizing::new(fs::read_to_string(&default_key_path)?);
                            parse_identities(&raw).map_err(|err| {
                                VaelwayError::Tls(format!(
                                    "failed to parse age identity file {}: {err}",
                                    default_key_path.display()
                                ))
                            })?
                        } else if age_recipient.is_none() {
                            let key = AgeKey::generate().map_err(|err| {
                                VaelwayError::Tls(format!("failed to generate age key: {err}"))
                            })?;
                            let content = Zeroizing::new(format!(
                                "# created by vaelway\n# public key: {}\n{}\n",
                                key.public_key(),
                                key.private_key()
                            ));
                            write_atomic_file(&default_key_path, content.as_bytes(), true)?;
                            vec![AgeIdentity::from_private_key(key.private_key()).map_err(
                                |err| {
                                    VaelwayError::Tls(format!("invalid generated age key: {err}"))
                                },
                            )?]
                        } else {
                            Vec::new()
                        }
                    }
                };

                let recipients = if let Some(raw_recipient) = age_recipient {
                    parse_recipients(raw_recipient)
                        .map_err(|err| VaelwayError::Tls(format!("invalid age recipient: {err}")))?
                } else {
                    identities
                        .iter()
                        .map(AgeIdentity::recipient)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|err| {
                            VaelwayError::Tls(format!(
                                "failed to derive age recipient from identity: {err}"
                            ))
                        })?
                };

                Self::open_with_age(
                    dir,
                    Some(AgeEncryptionConfig {
                        recipients,
                        identities,
                    }),
                )
            }
            CertStoreConfig::Memory => Err(VaelwayError::Config(
                "cannot construct FileCertificateStore from CertStoreConfig::Memory".to_owned(),
            )),
        }
    }

    /// Returns the root directory of this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns whether `neotales-age` encryption at rest is enabled.
    pub fn is_age_encrypted(&self) -> bool {
        self.age.is_some()
    }

    fn cert_path(&self, sanitized_id: &str) -> PathBuf {
        self.dir.join(format!("{sanitized_id}.crt.pem"))
    }

    fn key_pem_path(&self, sanitized_id: &str) -> PathBuf {
        self.dir.join(format!("{sanitized_id}.key.pem"))
    }

    fn key_age_path(&self, sanitized_id: &str) -> PathBuf {
        self.dir.join(format!("{sanitized_id}.key.age"))
    }

    fn meta_path(&self, sanitized_id: &str) -> PathBuf {
        self.dir.join(format!("{sanitized_id}.meta.json"))
    }

    fn read_entry_from_disk(&self, entry: &StoredEntry) -> Result<StoredCertificate, VaelwayError> {
        let cert_chain_pem = fs::read_to_string(self.cert_path(&entry.sanitized_id))?;
        let key_age_path = self.key_age_path(&entry.sanitized_id);
        let key_pem_path = self.key_pem_path(&entry.sanitized_id);

        let private_key_pem = if entry.metadata.encrypted_at_rest || key_age_path.exists() {
            let ciphertext = fs::read(&key_age_path)?;
            let identities = self
                .age
                .as_ref()
                .map_or(&[][..], |a| a.identities.as_slice());
            if identities.is_empty() {
                return Err(VaelwayError::Tls(format!(
                    "certificate '{}' key is age-encrypted but no age identity is configured",
                    entry.metadata.id
                )));
            }
            let plaintext =
                Zeroizing::new(AgeFile::decrypt(&ciphertext, identities).map_err(|err| {
                    VaelwayError::Tls(format!(
                        "failed to decrypt age key for '{}': {err}",
                        entry.metadata.id
                    ))
                })?);
            let pem_str = std::str::from_utf8(&plaintext).map_err(|err| {
                VaelwayError::Tls(format!("decrypted private key is not valid UTF-8: {err}"))
            })?;
            Zeroizing::new(pem_str.to_owned())
        } else {
            Zeroizing::new(fs::read_to_string(&key_pem_path)?)
        };

        Ok(StoredCertificate {
            metadata: entry.metadata.clone(),
            cert_chain_pem,
            private_key_pem,
        })
    }
}

#[async_trait::async_trait]
impl CertificateStore for FileCertificateStore {
    async fn get(&self, domain_or_id: &str) -> Result<Option<StoredCertificate>, VaelwayError> {
        let entry = {
            let guard = self.index.read().await;
            if let Some(exact) = guard.get(domain_or_id) {
                Some(exact.clone())
            } else {
                let lower = domain_or_id.to_ascii_lowercase();
                guard
                    .values()
                    .find(|e| {
                        e.metadata
                            .domains
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(&lower))
                    })
                    .or_else(|| {
                        guard
                            .values()
                            .find(|e| cert_matches_domain(&e.metadata.domains, domain_or_id))
                    })
                    .cloned()
            }
        };

        match entry {
            Some(e) => Ok(Some(self.read_entry_from_disk(&e)?)),
            None => Ok(None),
        }
    }

    async fn put(&self, cert: StoredCertificate) -> Result<CertMetadata, VaelwayError> {
        let sanitized_id = sanitize_cert_id(&cert.metadata.id)?;
        let mut metadata = cert.metadata.clone();
        metadata.encrypted_at_rest = self.age.is_some();

        let cert_path = self.cert_path(&sanitized_id);
        let key_pem_path = self.key_pem_path(&sanitized_id);
        let key_age_path = self.key_age_path(&sanitized_id);
        let meta_path = self.meta_path(&sanitized_id);

        write_atomic_file(&cert_path, cert.cert_chain_pem.as_bytes(), false)?;

        if let Some(ref age_cfg) = self.age {
            let encrypted = AgeFile::encrypt(cert.private_key_pem.as_bytes(), &age_cfg.recipients)
                .map_err(|err| {
                    VaelwayError::Tls(format!(
                        "failed to age-encrypt private key for '{}': {err}",
                        metadata.id
                    ))
                })?;
            write_atomic_file(&key_age_path, &encrypted, true)?;
            let _ = remove_if_exists(&key_pem_path);
        } else {
            write_atomic_file(&key_pem_path, cert.private_key_pem.as_bytes(), true)?;
            let _ = remove_if_exists(&key_age_path);
        }

        let meta_bytes = serde_json::to_vec_pretty(&metadata).map_err(|err| {
            VaelwayError::Tls(format!("failed to serialize cert metadata: {err}"))
        })?;
        write_atomic_file(&meta_path, &meta_bytes, false)?;

        self.index.write().await.insert(
            metadata.id.clone(),
            StoredEntry {
                sanitized_id,
                metadata: metadata.clone(),
            },
        );
        let _ = self.events.send(CertStoreEvent::Upserted(metadata.clone()));
        Ok(metadata)
    }

    async fn delete(&self, domain_or_id: &str) -> Result<bool, VaelwayError> {
        let removed = {
            let mut guard = self.index.write().await;
            if let Some(entry) = guard.remove(domain_or_id) {
                Some(entry)
            } else {
                let target_id = guard
                    .iter()
                    .find(|(_, e)| cert_matches_domain(&e.metadata.domains, domain_or_id))
                    .map(|(id, _)| id.clone());
                target_id.and_then(|id| guard.remove(&id))
            }
        };

        let Some(entry) = removed else {
            return Ok(false);
        };

        remove_if_exists(&self.cert_path(&entry.sanitized_id))?;
        remove_if_exists(&self.key_pem_path(&entry.sanitized_id))?;
        remove_if_exists(&self.key_age_path(&entry.sanitized_id))?;
        remove_if_exists(&self.meta_path(&entry.sanitized_id))?;

        let _ = self.events.send(CertStoreEvent::Deleted {
            id: entry.metadata.id,
        });
        Ok(true)
    }

    async fn list(&self) -> Result<Vec<CertMetadata>, VaelwayError> {
        let guard = self.index.read().await;
        Ok(guard.values().map(|e| e.metadata.clone()).collect())
    }

    fn subscribe(&self) -> broadcast::Receiver<CertStoreEvent> {
        self.events.subscribe()
    }
}

/// Opens a [`CertificateStore`] trait object from a declarative [`CertStoreConfig`].
pub fn open_certificate_store(
    cfg: &CertStoreConfig,
) -> Result<Arc<dyn CertificateStore>, VaelwayError> {
    match cfg {
        CertStoreConfig::Memory => Ok(Arc::new(MemoryCertificateStore::new())),
        CertStoreConfig::File { .. } => Ok(Arc::new(FileCertificateStore::from_store_config(cfg)?)),
    }
}

fn load_existing_entries(dir: &Path) -> Result<BTreeMap<String, StoredEntry>, VaelwayError> {
    let mut entries = BTreeMap::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = file_name.strip_suffix(".meta.json") else {
            continue;
        };
        if stem.starts_with('.') {
            continue;
        }
        let raw_meta = fs::read(&path)?;
        let metadata: CertMetadata = serde_json::from_slice(&raw_meta).map_err(|err| {
            VaelwayError::Tls(format!(
                "corrupt certificate metadata {}: {err}",
                path.display()
            ))
        })?;
        let cert_path = dir.join(format!("{stem}.crt.pem"));
        let key_path = if metadata.encrypted_at_rest {
            dir.join(format!("{stem}.key.age"))
        } else {
            dir.join(format!("{stem}.key.pem"))
        };
        if !cert_path.exists() || !key_path.exists() {
            return Err(VaelwayError::Tls(format!(
                "incomplete certificate bundle for '{}' in {}",
                metadata.id,
                dir.display()
            )));
        }
        entries.insert(
            metadata.id.clone(),
            StoredEntry {
                sanitized_id: stem.to_owned(),
                metadata,
            },
        );
    }
    Ok(entries)
}

/// Sanitizes a certificate identifier into a safe single filename component.
pub(crate) fn sanitize_cert_id(id: &str) -> Result<String, VaelwayError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(VaelwayError::Tls(
            "certificate identifier must not be empty".to_owned(),
        ));
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch == '*' {
            out.push_str("_wildcard_");
        } else if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    while out.contains("..") {
        out = out.replace("..", "__");
    }
    let out = out.trim_start_matches('.').to_owned();
    if out.is_empty() || out == "." || out == ".." {
        return Err(VaelwayError::Tls(format!(
            "certificate identifier '{id}' sanitized to empty path"
        )));
    }
    Ok(out)
}

/// Atomically writes `contents` to `dest` via a temporary file in the same directory and `fs::rename`.
///
/// When `secret_mode` is `true`, creates the file with Unix mode `0o600`.
pub(crate) fn write_atomic_file(
    dest: &Path,
    contents: &[u8],
    secret_mode: bool,
) -> Result<(), VaelwayError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("cert");
    let mut rand_bytes = [0_u8; 8];
    getrandom::fill(&mut rand_bytes)
        .map_err(|err| VaelwayError::Tls(format!("entropy error for atomic temp file: {err}")))?;
    let suffix = u64::from_be_bytes(rand_bytes);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix:016x}"));

    let mode = if secret_mode { 0o600 } else { 0o644 };
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res.map_err(VaelwayError::Io)
}

fn remove_if_exists(path: &Path) -> Result<(), VaelwayError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(VaelwayError::Io(err)),
    }
}

/// Documented adapter stub implementing [`vaelway_core::traits::VaelguardStore`].
///
/// Vaelguard central KMS and automated vault rotation are deferred past `0.0.0-alpha.0`.
/// This stub preserves the [`VaelguardStore`] extension seam so callers can wire Vaelguard
/// integrations cleanly without breaking trait signatures when the vault client ships.
#[derive(Clone, Debug)]
pub struct VaelguardStoreStub {
    endpoint: Option<String>,
    events: Arc<broadcast::Sender<CertStoreEvent>>,
}

impl Default for VaelguardStoreStub {
    fn default() -> Self {
        Self::new(None)
    }
}

impl VaelguardStoreStub {
    /// Creates a new Vaelguard store stub optionally configured with a future vault endpoint URL.
    pub fn new(endpoint: Option<String>) -> Self {
        let (tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            endpoint,
            events: Arc::new(tx),
        }
    }

    /// Returns the configured future Vaelguard vault endpoint, if any.
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }
}

#[async_trait::async_trait]
impl CertificateStore for VaelguardStoreStub {
    async fn get(&self, _domain_or_id: &str) -> Result<Option<StoredCertificate>, VaelwayError> {
        Err(VaelwayError::Tls(
            "NotImplemented: Vaelguard central KMS store is a seam stub in 0.0.0-alpha.0"
                .to_owned(),
        ))
    }

    async fn put(&self, _cert: StoredCertificate) -> Result<CertMetadata, VaelwayError> {
        Err(VaelwayError::Tls(
            "NotImplemented: Vaelguard central KMS store is a seam stub in 0.0.0-alpha.0"
                .to_owned(),
        ))
    }

    async fn delete(&self, _domain_or_id: &str) -> Result<bool, VaelwayError> {
        Err(VaelwayError::Tls(
            "NotImplemented: Vaelguard central KMS store is a seam stub in 0.0.0-alpha.0"
                .to_owned(),
        ))
    }

    async fn list(&self) -> Result<Vec<CertMetadata>, VaelwayError> {
        Err(VaelwayError::Tls(
            "NotImplemented: Vaelguard central KMS store is a seam stub in 0.0.0-alpha.0"
                .to_owned(),
        ))
    }

    fn subscribe(&self) -> broadcast::Receiver<CertStoreEvent> {
        self.events.subscribe()
    }
}

#[async_trait::async_trait]
impl VaelguardStore for VaelguardStoreStub {
    async fn request_rotation(
        &self,
        domain: &str,
        _reason: &str,
    ) -> Result<CertMetadata, VaelwayError> {
        Err(VaelwayError::Tls(format!(
            "NotImplemented: Vaelguard rotation for '{domain}' is not implemented in 0.0.0-alpha.0"
        )))
    }

    async fn vault_status(&self) -> Result<ProviderHealth, VaelwayError> {
        Ok(ProviderHealth {
            name: "vaelguard".to_owned(),
            healthy: false,
            degraded: true,
            message: Some(match &self.endpoint {
                Some(ep) => format!(
                    "Vaelguard KMS store stub (endpoint {ep} configured; vault client not implemented in 0.0.0-alpha.0)"
                ),
                None => "Vaelguard KMS store stub (not implemented in 0.0.0-alpha.0)".to_owned(),
            }),
            last_sync: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use neotales_age::AgeKey;
    use tempfile::TempDir;

    use super::*;
    use crate::dev_ca::DevCa;

    #[tokio::test]
    async fn memory_store_round_trip_and_events() {
        let store = MemoryCertificateStore::new();
        let mut rx = store.subscribe();

        let cert = DevCa::generate_self_signed(&["api.example.com".to_owned()], 30)
            .expect("generate self-signed");
        let meta = store.put(cert.clone()).await.expect("put cert");
        assert_eq!(meta.id, "api.example.com");

        let ev = rx.recv().await.expect("upsert event");
        assert_eq!(ev, CertStoreEvent::Upserted(meta.clone()));

        let fetched = store
            .get("api.example.com")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(fetched.cert_chain_pem, cert.cert_chain_pem);
        assert_eq!(
            fetched.private_key_pem.as_str(),
            cert.private_key_pem.as_str()
        );

        assert_eq!(store.list().await.expect("list").len(), 1);
        assert!(store.delete("api.example.com").await.expect("delete"));
        let del_ev = rx.recv().await.expect("delete event");
        assert_eq!(
            del_ev,
            CertStoreEvent::Deleted {
                id: "api.example.com".to_owned()
            }
        );
        assert!(store.get("api.example.com").await.expect("get").is_none());
    }

    #[tokio::test]
    async fn file_store_plain_round_trip_and_permissions() {
        let dir = TempDir::new().expect("tempdir");
        let store = FileCertificateStore::open(dir.path()).expect("open plain store");

        let cert = DevCa::generate_self_signed(&["*.example.com".to_owned()], 30)
            .expect("generate wildcard");
        let meta = store.put(cert.clone()).await.expect("put");
        assert!(!meta.encrypted_at_rest);

        let sanitized = sanitize_cert_id(&meta.id).expect("sanitized");
        let key_path = dir.path().join(format!("{sanitized}.key.pem"));
        let perms = fs::metadata(&key_path).expect("key metadata").permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);

        // Reopen store from disk to verify startup load and wildcard lookup
        let reopened = FileCertificateStore::open(dir.path()).expect("reopen");
        let listed = reopened.list().await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].serial_hex, meta.serial_hex);

        let loaded = reopened
            .get("app.example.com")
            .await
            .expect("get by wildcard")
            .expect("present");
        assert_eq!(
            loaded.private_key_pem.as_str(),
            cert.private_key_pem.as_str()
        );

        assert!(reopened.delete("*.example.com").await.expect("delete"));
        assert!(!key_path.exists());
    }

    #[tokio::test]
    async fn file_store_age_encrypted_round_trip() {
        let dir = TempDir::new().expect("tempdir");
        let key = AgeKey::generate().expect("generate age key");
        let recipient = AgeRecipient::from_public_key(key.public_key()).expect("recipient");
        let identity = AgeIdentity::from_private_key(key.private_key()).expect("identity");

        let store = FileCertificateStore::open_with_age(
            dir.path(),
            Some(AgeEncryptionConfig {
                recipients: vec![recipient],
                identities: vec![identity.clone()],
            }),
        )
        .expect("open age store");

        let cert = DevCa::generate_self_signed(&["vault.example.com".to_owned()], 30)
            .expect("generate cert");
        let meta = store.put(cert.clone()).await.expect("put encrypted");
        assert!(meta.encrypted_at_rest);

        let key_age_path = dir.path().join("vault.example.com.key.age");
        let key_pem_path = dir.path().join("vault.example.com.key.pem");
        assert!(key_age_path.exists());
        assert!(!key_pem_path.exists());
        assert_eq!(
            fs::metadata(&key_age_path)
                .expect("age metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let on_disk_bytes = fs::read(&key_age_path).expect("read .key.age");
        let on_disk_lossy = String::from_utf8_lossy(&on_disk_bytes);
        assert!(!on_disk_lossy.contains("BEGIN PRIVATE KEY"));

        // Reopen with same identity and decrypt
        let recipient2 = AgeRecipient::from_public_key(key.public_key()).expect("recipient2");
        let reopened = FileCertificateStore::open_with_age(
            dir.path(),
            Some(AgeEncryptionConfig {
                recipients: vec![recipient2],
                identities: vec![identity],
            }),
        )
        .expect("reopen age store");
        let fetched = reopened
            .get("vault.example.com")
            .await
            .expect("get decrypted")
            .expect("present");
        assert_eq!(
            fetched.private_key_pem.as_str(),
            cert.private_key_pem.as_str()
        );
    }

    #[tokio::test]
    async fn vaelguard_stub_reports_seam_status() {
        let stub = VaelguardStoreStub::new(Some("https://vault.internal:8443".to_owned()));
        let health = stub.vault_status().await.expect("vault_status");
        assert!(!health.healthy);
        assert!(health.degraded);
        assert!(
            health
                .message
                .as_deref()
                .is_some_and(|m| m.contains("not implemented"))
        );
        let rot = stub.request_rotation("api.example.com", "test").await;
        assert!(rot.is_err());
    }
}
