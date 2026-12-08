//! Zero-lock hot-path request outcome counters for Blue/Green watch windows.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;

/// Key identifying a watched `(service, slot, generation)` telemetry window.
pub type SlotWindowKey = (String, String, u64);

type WindowMap = HashMap<SlotWindowKey, Arc<SlotWindowCounters>>;

/// Atomic counters for a single `(service, slot, generation)` observation window.
#[derive(Debug, Default)]
pub struct SlotWindowCounters {
    /// Total requests routed to this slot generation.
    pub total_requests: AtomicU64,
    /// Total `5xx` responses or upstream transport failures observed.
    pub error_5xx: AtomicU64,
    /// Current unbroken streak of `5xx` or upstream failures.
    pub consecutive_failures: AtomicU32,
}

/// Point-in-time read snapshot of [`SlotWindowCounters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotWindowSnapshot {
    /// Total requests observed.
    pub total_requests: u64,
    /// Total `5xx` or upstream failure responses observed.
    pub error_5xx: u64,
    /// Current consecutive failure streak.
    pub consecutive_failures: u32,
}

impl SlotWindowSnapshot {
    /// Computes the observed error fraction in `[0.0, 1.0]`.
    ///
    /// Returns `0.0` when `total_requests == 0`.
    #[allow(clippy::cast_precision_loss)]
    pub fn error_rate(self) -> f64 {
        if self.total_requests == 0 {
            return 0.0;
        }
        (self.error_5xx as f64) / (self.total_requests as f64)
    }
}

/// Zero-lock hot-path outcome recorder shared between `vaelway-proxy` and `vaelway-deploy`.
///
/// Proxy worker tasks update counters through a lock-free [`ArcSwap::load`] without blocking
/// on control-plane mutations. Window registration and pruning serialize via an internal mutex
/// on the cold path and publish updated maps atomically.
#[derive(Clone, Debug, Default)]
pub struct SlotOutcomeRecorder {
    windows: Arc<ArcSwap<WindowMap>>,
    write_lock: Arc<Mutex<()>>,
}

impl SlotOutcomeRecorder {
    /// Creates an empty [`SlotOutcomeRecorder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a fresh zeroed counter window for `(service, slot, generation)`.
    pub fn register_window(
        &self,
        service: impl Into<String>,
        slot: impl Into<String>,
        generation: u64,
    ) -> Arc<SlotWindowCounters> {
        let key = (service.into(), slot.into(), generation);
        let counters = Arc::new(SlotWindowCounters::default());

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.windows.load();
        let mut next = (**current).clone();
        next.insert(key, Arc::clone(&counters));
        self.windows.store(Arc::new(next));

        counters
    }

    /// Records a successful (non-`5xx`) upstream response on the hot path without locking.
    ///
    /// Increments `total_requests` and resets `consecutive_failures` to `0`.
    pub fn record_success(&self, service: &str, slot: &str, generation: u64) {
        let guard = self.windows.load();
        if guard.is_empty() {
            return;
        }
        let key = (service.to_owned(), slot.to_owned(), generation);
        if let Some(counters) = guard.get(&key) {
            counters.total_requests.fetch_add(1, Ordering::Relaxed);
            counters.consecutive_failures.store(0, Ordering::Release);
        }
    }

    /// Records a `5xx` response or upstream connection/timeout failure on the hot path without locking.
    ///
    /// Increments `total_requests`, `error_5xx`, and `consecutive_failures`.
    pub fn record_5xx_or_failure(&self, service: &str, slot: &str, generation: u64) {
        let guard = self.windows.load();
        if guard.is_empty() {
            return;
        }
        let key = (service.to_owned(), slot.to_owned(), generation);
        if let Some(counters) = guard.get(&key) {
            counters.total_requests.fetch_add(1, Ordering::Relaxed);
            counters.error_5xx.fetch_add(1, Ordering::Relaxed);
            counters.consecutive_failures.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Reads an atomic snapshot of counters for `(service, slot, generation)`, if registered.
    pub fn snapshot_counts(
        &self,
        service: &str,
        slot: &str,
        generation: u64,
    ) -> Option<SlotWindowSnapshot> {
        let guard = self.windows.load();
        let key = (service.to_owned(), slot.to_owned(), generation);
        guard.get(&key).map(|counters| SlotWindowSnapshot {
            total_requests: counters.total_requests.load(Ordering::Relaxed),
            error_5xx: counters.error_5xx.load(Ordering::Relaxed),
            consecutive_failures: counters.consecutive_failures.load(Ordering::Acquire),
        })
    }

    /// Removes the counter window for `(service, slot, generation)`, returning `true` if present.
    pub fn remove_window(&self, service: &str, slot: &str, generation: u64) -> bool {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.windows.load();
        let key = (service.to_owned(), slot.to_owned(), generation);
        if !current.contains_key(&key) {
            return false;
        }
        let mut next = (**current).clone();
        let removed = next.remove(&key).is_some();
        self.windows.store(Arc::new(next));
        removed
    }

    /// Removes all tracked windows for `(service, slot)` older than `min_keep_generation`.
    ///
    /// Returns the number of pruned window entries.
    pub fn prune_old_generations(
        &self,
        service: &str,
        slot: &str,
        min_keep_generation: u64,
    ) -> usize {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.windows.load();
        let before = current.len();
        let mut next = (**current).clone();
        next.retain(|(svc, sl, generation), _| {
            !(svc == service && sl == slot && *generation < min_keep_generation)
        });
        let removed = before.saturating_sub(next.len());
        if removed > 0 {
            self.windows.store(Arc::new(next));
        }
        removed
    }

    /// Returns the number of currently registered telemetry windows.
    pub fn window_count(&self) -> usize {
        self.windows.load().len()
    }
}
