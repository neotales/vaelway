//! Lock-free runtime registry for named IP allow/deny lists (`Inline`, `File`, `Http`, `Api`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::IpFilterConfig;
use crate::error::VaelwayError;
use crate::ip_matcher::{CompiledIpList, ip_matches_net, is_catch_all_net, normalize_ip_net};

/// Origin kind of a named IP list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpListSourceKind {
    /// Static inline CIDRs from configuration.
    Inline,
    /// Local text or JSON CIDR file watched/polled on disk.
    File,
    /// Remote HTTP/HTTPS feed with last-known-good persistence.
    Http,
    /// Dynamic operator-managed bans via the Admin REST API.
    Api,
}

/// Control-plane status summary for a single named IP list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpListStatus {
    /// Configured list name.
    pub name: String,
    /// Feed source kind.
    pub source: IpListSourceKind,
    /// Number of active CIDR entries in the list.
    pub entries: usize,
    /// Number of coalesced IPv4/IPv6 intervals in the compiled matcher.
    pub coalesced_ranges: usize,
    /// Whether the list is stale (e.g., remote refresh failed past `max_stale`).
    pub stale: bool,
    /// Unix epoch seconds of the most recent refresh/sync check.
    pub last_checked_at: Option<i64>,
    /// Unix epoch seconds of the most recent content update.
    pub last_updated_at: Option<i64>,
    /// Last observed HTTP `ETag` header.
    pub etag: Option<String>,
    /// Last refresh/validation error, if any.
    pub last_error: Option<String>,
}

/// Single entry inside a named IP list (used for API bans and entry inspection).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiIpEntry {
    /// Canonicalized CIDR entry.
    pub cidr: IpNet,
    /// Unix epoch seconds when this entry was added or updated.
    pub added_at: i64,
    /// Optional Unix epoch seconds when this entry expires.
    pub expires_at: Option<i64>,
    /// Optional operator reason or note.
    pub reason: Option<String>,
}

/// On-disk last-known-good snapshot persisted for `http` IP lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LkgFeedFile {
    /// Schema format version (`1`).
    pub version: u32,
    /// Optional source URL that produced this snapshot (for cache invalidation on URL change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional HTTP `ETag` validator from the last successful fetch.
    pub etag: Option<String>,
    /// Optional HTTP `Last-Modified` header from the last successful fetch.
    pub last_modified: Option<String>,
    /// Unix epoch seconds when the feed was last fetched or confirmed `304 Not Modified`.
    pub fetched_at: i64,
    /// Validated CIDR entries.
    pub cidrs: Vec<IpNet>,
}

/// On-disk persistent snapshot for `api` dynamic ban IP lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBanFile {
    /// Schema format version (`1`).
    pub version: u32,
    /// Persisted dynamic entries (including optional expiry timestamps).
    pub entries: Vec<ApiIpEntry>,
}

#[derive(Clone, Debug)]
struct IpListMeta {
    source: IpListSourceKind,
    max_entries: usize,
    allow_catch_all: bool,
    stale: bool,
    last_checked_at: Option<i64>,
    last_updated_at: Option<i64>,
    etag: Option<String>,
    last_error: Option<String>,
    raw_cidrs: Vec<IpNet>,
    api_entries: BTreeMap<IpNet, ApiIpEntry>,
}

/// Thread-safe handle to a single named IP list and its lock-free [`CompiledIpList`].
pub struct IpListHandle {
    name: String,
    compiled: ArcSwap<CompiledIpList>,
    meta: RwLock<IpListMeta>,
}

impl fmt::Debug for IpListHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let compiled = self.compiled.load();
        f.debug_struct("IpListHandle")
            .field("name", &self.name)
            .field("entries", &compiled.len_cidrs())
            .field("coalesced_ranges", &compiled.len_ranges())
            .finish_non_exhaustive()
    }
}

impl IpListHandle {
    fn new(
        name: String,
        source: IpListSourceKind,
        max_entries: usize,
        allow_catch_all: bool,
    ) -> Self {
        Self {
            name,
            compiled: ArcSwap::from_pointee(CompiledIpList::default()),
            meta: RwLock::new(IpListMeta {
                source,
                max_entries,
                allow_catch_all,
                stale: false,
                last_checked_at: None,
                last_updated_at: None,
                etag: None,
                last_error: None,
                raw_cidrs: Vec::new(),
                api_entries: BTreeMap::new(),
            }),
        }
    }

    /// Returns the list name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Tests whether `ip` is matched by the currently active compiled list.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.compiled.load().contains(ip)
    }

    /// Loads an immutable snapshot guard of the current [`CompiledIpList`].
    pub fn compiled(&self) -> Arc<CompiledIpList> {
        self.compiled.load_full()
    }

    /// Returns a point-in-time [`IpListStatus`] for this list.
    pub fn status(&self) -> IpListStatus {
        let compiled = self.compiled.load();
        let meta = self
            .meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        IpListStatus {
            name: self.name.clone(),
            source: meta.source,
            entries: compiled.len_cidrs(),
            coalesced_ranges: compiled.len_ranges(),
            stale: meta.stale,
            last_checked_at: meta.last_checked_at,
            last_updated_at: meta.last_updated_at,
            etag: meta.etag.clone(),
            last_error: meta.last_error.clone(),
        }
    }

    /// Returns `(total_entries, page)` for paginated entry inspection.
    pub fn entries(&self, offset: usize, limit: usize) -> (usize, Vec<ApiIpEntry>) {
        let meta = self
            .meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if meta.source == IpListSourceKind::Api {
            let total = meta.api_entries.len();
            let items = meta
                .api_entries
                .values()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect();
            (total, items)
        } else {
            let total = meta.raw_cidrs.len();
            let added_at = meta.last_updated_at.unwrap_or(0);
            let items = meta
                .raw_cidrs
                .iter()
                .skip(offset)
                .take(limit)
                .map(|&cidr| ApiIpEntry {
                    cidr,
                    added_at,
                    expires_at: None,
                    reason: None,
                })
                .collect();
            (total, items)
        }
    }
}

/// Shared lock-free registry of named IP lists owned by the runtime/proxy and queried on L7/L4/admin paths.
pub struct IpListRegistry {
    lists: ArcSwap<BTreeMap<String, Arc<IpListHandle>>>,
    write_lock: Mutex<()>,
}

impl Default for IpListRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for IpListRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.lists.load().len();
        f.debug_struct("IpListRegistry")
            .field("list_count", &count)
            .finish_non_exhaustive()
    }
}

impl IpListRegistry {
    /// Creates an empty [`IpListRegistry`].
    pub fn new() -> Self {
        Self {
            lists: ArcSwap::from_pointee(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    /// Returns `true` if named list `name` exists and contains `ip`.
    pub fn contains_in_list(&self, name: &str, ip: IpAddr) -> bool {
        self.lists
            .load()
            .get(name)
            .is_some_and(|handle| handle.contains(ip))
    }

    /// Returns `true` if `ip` matches any of the named lists in `lists`.
    pub fn matches_any_list(&self, lists: &[String], ip: IpAddr) -> bool {
        if lists.is_empty() {
            return false;
        }
        let map = self.lists.load();
        lists
            .iter()
            .any(|name| map.get(name).is_some_and(|handle| handle.contains(ip)))
    }

    /// Evaluates an [`IpFilterConfig`] with deny-first semantics.
    ///
    /// Returns `Some(reason_or_list)` when `ip` is denied, or `None` when allowed.
    /// Evaluation order:
    /// 1. `filter.deny` (returns `Some("deny")`)
    /// 2. `filter.deny_lists` (returns `Some(list_name)`)
    /// 3. `filter.allow` + `filter.allow_lists` if either is non-empty (returns `Some("allow")` if unmatched)
    pub fn matches_filter(&self, filter: &IpFilterConfig, ip: IpAddr) -> Option<String> {
        if filter.deny.iter().any(|net| ip_matches_net(net, ip)) {
            return Some("deny".to_owned());
        }

        let map = if filter.deny_lists.is_empty() && filter.allow_lists.is_empty() {
            None
        } else {
            Some(self.lists.load())
        };

        if let Some(ref map) = map {
            for name in &filter.deny_lists {
                if map.get(name).is_some_and(|handle| handle.contains(ip)) {
                    return Some(name.clone());
                }
            }
        }

        if !filter.allow.is_empty() || !filter.allow_lists.is_empty() {
            let in_inline = filter.allow.iter().any(|net| ip_matches_net(net, ip));
            let in_named = map.as_ref().is_some_and(|map| {
                filter
                    .allow_lists
                    .iter()
                    .any(|name| map.get(name).is_some_and(|handle| handle.contains(ip)))
            });
            if !in_inline && !in_named {
                return Some("allow".to_owned());
            }
        }

        None
    }

    /// Registers or updates metadata for a named IP list.
    ///
    /// If `name` already exists with the same `source`, its existing compiled matcher, entries,
    /// and sync timestamps are preserved across configuration reloads.
    pub fn upsert_list(
        &self,
        name: &str,
        source: IpListSourceKind,
        max_entries: usize,
        allow_catch_all: bool,
    ) -> Arc<IpListHandle> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.lists.load();
        if let Some(existing) = current.get(name) {
            let mut meta = existing
                .meta
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if meta.source == source {
                meta.max_entries = max_entries;
                meta.allow_catch_all = allow_catch_all;
                return Arc::clone(existing);
            }
        }

        let handle = Arc::new(IpListHandle::new(
            name.to_owned(),
            source,
            max_entries,
            allow_catch_all,
        ));
        let mut next = (**current).clone();
        next.insert(name.to_owned(), Arc::clone(&handle));
        self.lists.store(Arc::new(next));
        handle
    }

    /// Replaces the compiled matcher for `name` after enforcing entry and catch-all guardrails.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Validation`] when the list is unknown, exceeds `max_entries`, or contains a forbidden catch-all network.
    pub fn update_compiled(
        &self,
        name: &str,
        cidrs: &[IpNet],
        etag: Option<String>,
        updated_at: i64,
    ) -> Result<(), VaelwayError> {
        let map = self.lists.load();
        let handle = map
            .get(name)
            .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))?;

        let mut meta = handle
            .meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if cidrs.len() > meta.max_entries {
            return Err(VaelwayError::Config(format!(
                "ip_list '{name}' exceeds max_entries ({} > {})",
                cidrs.len(),
                meta.max_entries
            )));
        }
        if !meta.allow_catch_all && cidrs.iter().any(|net| is_catch_all_net(*net)) {
            return Err(VaelwayError::Config(format!(
                "ip_list '{name}' contains catch-all /0 CIDR without allow_catch_all = true"
            )));
        }

        let compiled = CompiledIpList::new(cidrs);
        if !meta.allow_catch_all && compiled.is_catch_all() {
            return Err(VaelwayError::Config(format!(
                "ip_list '{name}' CIDRs coalesce to a catch-all without allow_catch_all = true"
            )));
        }
        handle.compiled.store(Arc::new(compiled));
        meta.raw_cidrs = cidrs.to_vec();
        meta.etag = etag;
        meta.last_updated_at = Some(updated_at);
        meta.last_checked_at = Some(updated_at);
        meta.stale = false;
        meta.last_error = None;
        Ok(())
    }

    /// Records a sync/refresh error on `name` while preserving the existing compiled matcher.
    pub fn mark_error(&self, name: &str, error: impl Into<String>, checked_at: i64, stale: bool) {
        let map = self.lists.load();
        if let Some(handle) = map.get(name) {
            let mut meta = handle
                .meta
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            meta.last_checked_at = Some(checked_at);
            meta.last_error = Some(error.into());
            meta.stale = stale;
        }
    }

    /// Records a successful conditional check (such as HTTP `304 Not Modified`), clearing
    /// staleness and error state without recompiling.
    pub fn mark_checked(&self, name: &str, checked_at: i64, etag: Option<String>) {
        let map = self.lists.load();
        if let Some(handle) = map.get(name) {
            let mut meta = handle
                .meta
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            meta.last_checked_at = Some(checked_at);
            meta.stale = false;
            meta.last_error = None;
            if etag.is_some() {
                meta.etag = etag;
            }
        }
    }

    /// Updates only the `stale` flag for `name` without altering `last_error` or timestamps.
    pub fn set_stale(&self, name: &str, stale: bool) {
        let map = self.lists.load();
        if let Some(handle) = map.get(name) {
            let mut meta = handle
                .meta
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            meta.stale = stale;
        }
    }

    /// Removes any lists not present in `active_names`.
    pub fn remove_missing(&self, active_names: &BTreeSet<String>) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.lists.load();
        if current.keys().all(|name| active_names.contains(name)) {
            return;
        }
        let mut next = (**current).clone();
        next.retain(|name, _| active_names.contains(name));
        self.lists.store(Arc::new(next));
    }

    /// Returns status summaries for all registered lists in name order.
    pub fn statuses(&self) -> Vec<IpListStatus> {
        self.lists
            .load()
            .values()
            .map(|handle| handle.status())
            .collect()
    }

    /// Returns the status summary for `name`, if registered.
    pub fn status(&self, name: &str) -> Option<IpListStatus> {
        self.lists.load().get(name).map(|handle| handle.status())
    }

    /// Returns paginated entries for `name`, or `None` if `name` is not registered.
    pub fn entries(
        &self,
        name: &str,
        offset: usize,
        limit: usize,
    ) -> Option<(usize, Vec<ApiIpEntry>)> {
        self.lists
            .load()
            .get(name)
            .map(|handle| handle.entries(offset, limit))
    }

    /// Inserts or replaces an entry in an `Api` IP list and atomically swaps the compiled matcher.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Validation`] when the list is unknown/not `api`-sourced or already at `max_entries`, and [`VaelwayError::Conflict`] on a duplicate entry.
    pub fn add_api_entry(&self, name: &str, mut entry: ApiIpEntry) -> Result<(), VaelwayError> {
        let map = self.lists.load();
        let handle = map
            .get(name)
            .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))?;

        let mut meta = handle
            .meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if meta.source != IpListSourceKind::Api {
            return Err(VaelwayError::Conflict(format!(
                "ip_list '{name}' has source {:?}, expected api",
                meta.source
            )));
        }

        entry.cidr = normalize_ip_net(entry.cidr);
        if is_catch_all_net(entry.cidr) && !meta.allow_catch_all {
            return Err(VaelwayError::Config(format!(
                "ip_list '{name}' rejects catch-all /0 CIDR without allow_catch_all = true"
            )));
        }

        if !meta.api_entries.contains_key(&entry.cidr) && meta.api_entries.len() >= meta.max_entries
        {
            return Err(VaelwayError::Conflict(format!(
                "ip_list '{name}' reached max_entries ({})",
                meta.max_entries
            )));
        }

        // Compile the candidate before mutating state so a split-half entry
        // that coalesces to a catch-all fails cleanly with no partial state.
        let mut candidate: Vec<IpNet> = meta.api_entries.keys().copied().collect();
        if !meta.api_entries.contains_key(&entry.cidr) {
            candidate.push(entry.cidr);
        }
        let compiled = CompiledIpList::new(&candidate);
        if !meta.allow_catch_all && compiled.is_catch_all() {
            return Err(VaelwayError::Config(format!(
                "ip_list '{name}' entry would coalesce to a catch-all without allow_catch_all = true"
            )));
        }

        let updated_at = entry.added_at;
        meta.api_entries.insert(entry.cidr, entry);
        handle.compiled.store(Arc::new(compiled));
        meta.last_updated_at = Some(updated_at);
        meta.last_checked_at = Some(updated_at);
        meta.stale = false;
        meta.last_error = None;
        Ok(())
    }

    /// Removes `cidr` from an `Api` IP list and recompiles if present.
    ///
    /// # Errors
    ///
    /// Returns [`VaelwayError::Validation`] when the list is absent.
    pub fn remove_api_entry(&self, name: &str, cidr: IpNet) -> Result<bool, VaelwayError> {
        let map = self.lists.load();
        let handle = map
            .get(name)
            .ok_or_else(|| VaelwayError::NotFound(format!("ip_list '{name}'")))?;

        let mut meta = handle
            .meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if meta.source != IpListSourceKind::Api {
            return Err(VaelwayError::Conflict(format!(
                "ip_list '{name}' has source {:?}, expected api",
                meta.source
            )));
        }

        let canonical = normalize_ip_net(cidr);
        let removed = meta.api_entries.remove(&canonical).is_some();
        if removed {
            let cidrs: Vec<IpNet> = meta.api_entries.keys().copied().collect();
            handle.compiled.store(Arc::new(CompiledIpList::new(&cidrs)));
        }
        Ok(removed)
    }

    /// Removes expired entries (`expires_at <= now_unix`) across all `Api` lists and recompiles
    /// modified lists. Returns the names of lists from which at least one entry was pruned.
    pub fn prune_expired_api_entries(&self, now_unix: i64) -> Vec<String> {
        let map = self.lists.load();
        let mut pruned_lists = Vec::new();

        for (name, handle) in map.iter() {
            let mut meta = handle
                .meta
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if meta.source != IpListSourceKind::Api {
                continue;
            }
            let before = meta.api_entries.len();
            meta.api_entries
                .retain(|_, entry| entry.expires_at.is_none_or(|exp| exp > now_unix));
            if meta.api_entries.len() != before {
                let cidrs: Vec<IpNet> = meta.api_entries.keys().copied().collect();
                handle.compiled.store(Arc::new(CompiledIpList::new(&cidrs)));
                meta.last_updated_at = Some(now_unix);
                pruned_lists.push(name.clone());
            }
        }

        pruned_lists
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_first_filter_evaluation_and_canonical_matching() {
        let reg = IpListRegistry::new();
        reg.upsert_list("allow_feed", IpListSourceKind::Inline, 100, false);
        reg.upsert_list("deny_feed", IpListSourceKind::Inline, 100, false);

        reg.update_compiled(
            "allow_feed",
            &[
                "10.0.0.0/8".parse().unwrap(),
                "192.0.2.0/24".parse().unwrap(),
            ],
            None,
            100,
        )
        .unwrap();
        reg.update_compiled("deny_feed", &["192.0.2.50/32".parse().unwrap()], None, 100)
            .unwrap();

        let filter = IpFilterConfig {
            allow: vec!["203.0.113.0/24".parse().unwrap()],
            deny: vec!["10.1.2.3/32".parse().unwrap()],
            allow_lists: vec!["allow_feed".to_owned()],
            deny_lists: vec!["deny_feed".to_owned()],
        };

        // Inline deny beats inline/named allow
        assert_eq!(
            reg.matches_filter(&filter, "10.1.2.3".parse().unwrap())
                .as_deref(),
            Some("deny")
        );
        // Named deny list beats named allow list (even via IPv4-mapped IPv6)
        assert_eq!(
            reg.matches_filter(&filter, "::ffff:192.0.2.50".parse().unwrap())
                .as_deref(),
            Some("deny_feed")
        );
        // Allowed via allow_feed
        assert_eq!(
            reg.matches_filter(&filter, "192.0.2.51".parse().unwrap()),
            None
        );
        // Allowed via inline allow
        assert_eq!(
            reg.matches_filter(&filter, "203.0.113.9".parse().unwrap()),
            None
        );
        // Unmatched when allow/allow_lists non-empty -> denied
        assert_eq!(
            reg.matches_filter(&filter, "198.51.100.1".parse().unwrap())
                .as_deref(),
            Some("allow")
        );
    }

    #[test]
    fn api_entries_lifecycle_pagination_and_pruning() {
        let reg = IpListRegistry::new();
        reg.upsert_list("bans", IpListSourceKind::Api, 2, false);

        reg.add_api_entry(
            "bans",
            ApiIpEntry {
                cidr: "::ffff:198.51.100.10/128".parse().unwrap(),
                added_at: 100,
                expires_at: Some(200),
                reason: Some("brute force".to_owned()),
            },
        )
        .unwrap();
        reg.add_api_entry(
            "bans",
            ApiIpEntry {
                cidr: "203.0.113.0/24".parse().unwrap(),
                added_at: 110,
                expires_at: None,
                reason: None,
            },
        )
        .unwrap();

        assert!(reg.contains_in_list("bans", "198.51.100.10".parse().unwrap()));
        assert!(reg.contains_in_list("bans", "203.0.113.42".parse().unwrap()));

        // Exceeds max_entries = 2
        assert!(
            reg.add_api_entry(
                "bans",
                ApiIpEntry {
                    cidr: "192.0.2.1/32".parse().unwrap(),
                    added_at: 120,
                    expires_at: None,
                    reason: None,
                },
            )
            .is_err()
        );

        let (total, page) = reg.entries("bans", 1, 1).unwrap();
        assert_eq!(total, 2);
        assert_eq!(page.len(), 1);

        // Prune expired at t=200
        let pruned = reg.prune_expired_api_entries(200);
        assert_eq!(pruned, vec!["bans"]);
        assert!(!reg.contains_in_list("bans", "198.51.100.10".parse().unwrap()));
        assert!(reg.contains_in_list("bans", "203.0.113.42".parse().unwrap()));

        assert!(
            reg.remove_api_entry("bans", "203.0.113.0/24".parse().unwrap())
                .unwrap()
        );
        assert!(!reg.contains_in_list("bans", "203.0.113.42".parse().unwrap()));
    }

    #[test]
    fn error_and_checked_updates_and_remove_missing() {
        let reg = IpListRegistry::new();
        reg.upsert_list("feed", IpListSourceKind::Http, 10, false);
        reg.update_compiled(
            "feed",
            &["192.0.2.0/24".parse().unwrap()],
            Some("\"v1\"".to_owned()),
            1000,
        )
        .unwrap();

        reg.mark_error("feed", "timeout", 1010, true);
        let st = reg.status("feed").unwrap();
        assert!(st.stale);
        assert_eq!(st.last_error.as_deref(), Some("timeout"));
        assert!(reg.contains_in_list("feed", "192.0.2.5".parse().unwrap()));

        reg.mark_checked("feed", 1020, Some("\"v2\"".to_owned()));
        let st = reg.status("feed").unwrap();
        assert!(!st.stale);
        assert_eq!(st.last_error, None);
        assert_eq!(st.etag.as_deref(), Some("\"v2\""));

        reg.upsert_list("other", IpListSourceKind::Inline, 10, false);
        assert_eq!(reg.statuses().len(), 2);

        let keep = BTreeSet::from(["feed".to_owned()]);
        reg.remove_missing(&keep);
        assert_eq!(reg.statuses().len(), 1);
        assert!(reg.status("other").is_none());
    }

    #[test]
    fn update_compiled_rejects_mapped_catch_all_unless_allowed() {
        let reg = IpListRegistry::new();
        reg.upsert_list("strict", IpListSourceKind::Inline, 10, false);
        let mapped_all: IpNet = "::ffff:0.0.0.0/96".parse().unwrap();
        assert!(
            reg.update_compiled("strict", &[mapped_all], None, 1)
                .is_err()
        );

        reg.upsert_list("permissive", IpListSourceKind::Inline, 10, true);
        reg.update_compiled("permissive", &[mapped_all], None, 1)
            .unwrap();
        assert!(reg.contains_in_list("permissive", "192.0.2.5".parse().unwrap()));
    }

    #[test]
    fn wide_ipv6_catch_all_rejected_in_update_compiled_and_api_entry() {
        let reg = IpListRegistry::new();
        reg.upsert_list("strict", IpListSourceKind::Inline, 10, false);
        reg.upsert_list("permissive", IpListSourceKind::Inline, 10, true);
        reg.upsert_list("bans_strict", IpListSourceKind::Api, 10, false);
        reg.upsert_list("bans_permissive", IpListSourceKind::Api, 10, true);
        for cidr in ["::/95", "::ffff:0:0/95", "::/1"] {
            let net: IpNet = cidr.parse().unwrap();
            assert!(
                reg.update_compiled("strict", &[net], None, 1).is_err(),
                "{cidr}"
            );
            reg.update_compiled("permissive", &[net], None, 1).unwrap();
            let entry = ApiIpEntry {
                cidr: net,
                added_at: 1,
                expires_at: None,
                reason: None,
            };
            assert!(
                reg.add_api_entry("bans_strict", entry.clone()).is_err(),
                "{cidr} api"
            );
            reg.add_api_entry("bans_permissive", entry).unwrap();
        }
    }

    #[test]
    fn split_half_catch_all_rejected_in_update_compiled_and_api_entry() {
        let reg = IpListRegistry::new();
        reg.upsert_list("strict", IpListSourceKind::Inline, 10, false);
        reg.upsert_list("permissive", IpListSourceKind::Inline, 10, true);
        reg.upsert_list("bans_strict", IpListSourceKind::Api, 10, false);
        reg.upsert_list("bans_permissive", IpListSourceKind::Api, 10, true);

        let splits: [(Vec<IpNet>, &str, &str); 2] = [
            (
                vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()],
                "10.0.0.1",
                "200.0.0.1",
            ),
            (
                vec!["::/1".parse().unwrap(), "8000::/1".parse().unwrap()],
                "2001:db8::1",
                "8000::1",
            ),
        ];
        for (cidrs, first_hit, second_hit) in &splits {
            assert!(
                reg.update_compiled("strict", cidrs, None, 1).is_err(),
                "{cidrs:?} update_compiled strict"
            );
            reg.update_compiled("permissive", cidrs, None, 1).unwrap();
            assert!(reg.contains_in_list("permissive", first_hit.parse().unwrap()));
            assert!(reg.contains_in_list("permissive", second_hit.parse().unwrap()));

            // First half alone is accepted (IPv4 split); the completing half
            // must fail cleanly without mutating entries or the compiled
            // matcher. `::/1` alone is already a per-entry catch-all, so for
            // IPv6 the first add itself is rejected with no state either.
            let first = reg.add_api_entry(
                "bans_strict",
                ApiIpEntry {
                    cidr: cidrs[0],
                    added_at: 1,
                    expires_at: None,
                    reason: None,
                },
            );
            if first.is_ok() {
                assert!(
                    reg.add_api_entry(
                        "bans_strict",
                        ApiIpEntry {
                            cidr: cidrs[1],
                            added_at: 2,
                            expires_at: None,
                            reason: None,
                        },
                    )
                    .is_err(),
                    "{cidrs:?} add_api_entry strict completing half"
                );
                let (total, _) = reg.entries("bans_strict", 0, 10).unwrap();
                assert_eq!(total, 1, "no partial mutation on rejected completing half");
                assert!(reg.contains_in_list("bans_strict", first_hit.parse().unwrap()));
                reg.remove_api_entry("bans_strict", cidrs[0]).unwrap();
            } else {
                let (total, _) = reg.entries("bans_strict", 0, 10).unwrap();
                assert_eq!(total, 0, "no partial mutation on rejected first half");
            }
            assert!(!reg.contains_in_list("bans_strict", second_hit.parse().unwrap()));

            for net in cidrs {
                reg.add_api_entry(
                    "bans_permissive",
                    ApiIpEntry {
                        cidr: *net,
                        added_at: 1,
                        expires_at: None,
                        reason: None,
                    },
                )
                .unwrap();
            }
            assert!(reg.contains_in_list("bans_permissive", second_hit.parse().unwrap()));
            for net in cidrs {
                reg.remove_api_entry("bans_permissive", *net).unwrap();
            }
        }
    }

    #[test]
    fn lkg_feed_file_deserializes_with_or_without_url() {
        let legacy = r#"{"version":1,"etag":"\"v1\"","last_modified":null,"fetched_at":10,"cidrs":["192.0.2.0/24"]}"#;
        let parsed: LkgFeedFile = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.url, None);
        assert_eq!(parsed.cidrs.len(), 1);

        let with_url = LkgFeedFile {
            version: 1,
            url: Some("https://feeds.example/list.txt".to_owned()),
            etag: None,
            last_modified: None,
            fetched_at: 20,
            cidrs: parsed.cidrs,
        };
        let roundtrip: LkgFeedFile =
            serde_json::from_slice(&serde_json::to_vec(&with_url).unwrap()).unwrap();
        assert_eq!(
            roundtrip.url.as_deref(),
            Some("https://feeds.example/list.txt")
        );
    }
    #[test]
    fn concurrent_readers_vs_writers_no_torn_state() {
        use std::sync::Arc as StdArc;
        let reg = StdArc::new(IpListRegistry::new());
        reg.upsert_list("bans", IpListSourceKind::Inline, 100_000, false);
        reg.upsert_list("api_bans", IpListSourceKind::Api, 100_000, false);
        let set_a: Vec<IpNet> = vec!["192.0.2.0/24".parse().unwrap()];
        let set_b: Vec<IpNet> = vec!["198.51.100.0/24".parse().unwrap()];
        reg.update_compiled("bans", &set_a, None, 1).unwrap();
        let filter = IpFilterConfig {
            deny_lists: vec!["bans".into()],
            ..IpFilterConfig::default()
        };
        let mut handles = Vec::new();
        // Writers: alternate compiled sets, churn API entries, prune.
        for _ in 0..2 {
            let reg = reg.clone();
            let a = set_a.clone();
            let b = set_b.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..200_u32 {
                    let _ = reg.update_compiled("bans", if i % 2 == 0 { &a } else { &b }, None, 1);
                    let cidr: IpNet = format!("203.0.113.{}/32", i % 200).parse().unwrap();
                    let _ = reg.add_api_entry(
                        "api_bans",
                        ApiIpEntry {
                            cidr,
                            added_at: 100,
                            expires_at: Some(150),
                            reason: None,
                        },
                    );
                    let _ = reg.remove_api_entry("api_bans", cidr);
                    let _ = reg.prune_expired_api_entries(200);
                }
            }));
        }
        // Readers: filter evaluation must never panic or tear.
        for _ in 0..4 {
            let reg = reg.clone();
            let filter = filter.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..500 {
                    let _ = reg.matches_filter(&filter, "192.0.2.9".parse().unwrap());
                    let _ = reg.contains_in_list("bans", "198.51.100.9".parse().unwrap());
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        reg.update_compiled("bans", &set_a, None, 9).unwrap();
        assert!(reg.contains_in_list("bans", "192.0.2.9".parse().unwrap()));
        assert!(!reg.contains_in_list("bans", "198.51.100.9".parse().unwrap()));
    }
}
