//! Shared health state, bounded connection reservations, and deterministic load balancing.

use std::collections::{BTreeMap, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use http::HeaderMap;
use neotales_resilience::{BreakerState, Bulkhead, CircuitBreaker, Class, Exec, Pipeline, Policy};
use time::OffsetDateTime;
use vaelway_core::config::{CircuitBreakerConfig, LbAlgorithm, PassiveHealthConfig};
use vaelway_core::snapshot::{CompiledService, RuntimeSnapshot, UpstreamTarget};
use vaelway_core::traits::{
    ServiceHealthReport, SlotHealthChecker, SlotHealthSummary, SlotStatusReport,
    UpstreamHealthReport,
};

#[derive(Debug)]
struct Health {
    active: bool,
    successes: u32,
    failures: u32,
    passive_failures: u32,
    ejected_until: Option<Instant>,
    breaker_until: Option<Instant>,
    checked: Option<OffsetDateTime>,
}

/// Health and connection state of a single backend.
#[derive(Debug)]
pub struct UpstreamPoolState {
    /// Backend configuration.
    pub target: UpstreamTarget,
    /// Current connection reservations.
    pub in_flight: AtomicUsize,
    /// Consecutive-failure breaker.
    pub breaker: CircuitBreaker,
    health: Mutex<Health>,
    passive: Option<PassiveHealthConfig>,
    break_duration: Duration,
    breaker_config: Option<CircuitBreakerConfig>,
    probe_reserved: AtomicBool,
    service: String,
}

impl UpstreamPoolState {
    fn new(target: UpstreamTarget, service: Option<&CompiledService>, name: &str) -> Self {
        let breaker = service.and_then(|s| s.circuit_breaker.as_ref());
        Self {
            target,
            in_flight: AtomicUsize::new(0),
            breaker: CircuitBreaker::new(
                breaker.map_or(u32::MAX, |b| b.failure_threshold),
                breaker.map_or(Duration::ZERO, |b| b.break_duration.0),
            )
            .expect("validated breaker threshold"),
            health: Mutex::new(Health {
                active: true,
                successes: 0,
                failures: 0,
                passive_failures: 0,
                ejected_until: None,
                breaker_until: None,
                checked: None,
            }),
            passive: service.and_then(|s| s.passive_health.clone()),
            break_duration: breaker.map_or(Duration::ZERO, |b| b.break_duration.0),
            breaker_config: breaker.cloned(),
            probe_reserved: AtomicBool::new(false),
            service: name.into(),
        }
    }

    /// Whether the backend is currently eligible, including connection limits.
    pub fn healthy(&self) -> bool {
        self.eligible(false)
    }

    fn eligible(&self, allow_unhealthy: bool) -> bool {
        let h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        (allow_unhealthy
            || (h.active && h.ejected_until.is_none_or(|until| Instant::now() >= until)))
            && (self.breaker.state() != BreakerState::Open
                || h.breaker_until.is_some_and(|until| Instant::now() >= until))
            && self
                .target
                .max_conns
                .is_none_or(|max| self.in_flight.load(Ordering::Relaxed) < max)
    }

    /// Updates passive health and the resilience circuit breaker after an attempt.
    pub fn record_outcome(&self, success: bool) {
        let pipeline = Pipeline::<(), ()>::new([Policy::breaker(self.breaker.clone())]);
        let _ = pipeline.execute(
            |_| if success { Ok(()) } else { Err(()) },
            &Exec::new(),
            |_| Class::Handled,
            |_| {},
            || 0,
            |_| {},
        );
        let mut h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        if success {
            h.passive_failures = 0;
            h.ejected_until = None;
        } else {
            h.passive_failures = h.passive_failures.saturating_add(1);
            if let Some(policy) = &self.passive
                && h.passive_failures >= policy.consecutive_failures
            {
                h.ejected_until = Some(Instant::now() + policy.eject_duration.0);
            }
        }
        if self.breaker.state() == BreakerState::Open
            && h.breaker_until.is_none_or(|t| Instant::now() >= t)
        {
            h.breaker_until = Some(Instant::now() + self.break_duration);
        }
        let state = match self.breaker.state() {
            BreakerState::Closed => 0.0,
            BreakerState::Open => 1.0,
            BreakerState::HalfOpen => 0.5,
        };
        metrics::gauge!("vaelway_circuit_breaker_state", "service" => self.service.clone(), "upstream" => self.target.address.clone())
            .set(state);
    }

    fn probe(&self, success: bool, healthy: u32, unhealthy: u32) {
        let mut h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        h.checked = Some(OffsetDateTime::now_utc());
        if success {
            h.successes = h.successes.saturating_add(1);
            h.failures = 0;
            if h.successes >= healthy {
                h.active = true;
            }
        } else {
            h.failures = h.failures.saturating_add(1);
            h.successes = 0;
            if h.failures >= unhealthy {
                h.active = false;
            }
        }
        let state = match self.breaker.state() {
            BreakerState::Closed => 0.0,
            BreakerState::Open => 1.0,
            BreakerState::HalfOpen => 0.5,
        };
        metrics::gauge!("vaelway_circuit_breaker_state", "service" => self.service.clone(), "upstream" => self.target.address.clone())
            .set(state);
    }

    fn report(&self) -> UpstreamHealthReport {
        let healthy = self.healthy();
        let h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        UpstreamHealthReport {
            address: self.target.address.clone(),
            healthy,
            active_connections: self.in_flight.load(Ordering::Relaxed) as u64,
            consecutive_failures: h.passive_failures,
            circuit_state: match self.breaker.state() {
                BreakerState::Closed => "closed",
                BreakerState::Open => "open",
                BreakerState::HalfOpen => "half_open",
            }
            .into(),
            last_error: (!healthy).then(|| "upstream unavailable".into()),
            last_checked: h.checked,
        }
    }
}

/// RAII reservation held until the response body or TCP tunnel completes.
#[derive(Debug)]
pub struct SelectedUpstream {
    /// Deployment slot.
    pub slot: String,
    /// Deployment generation.
    pub generation: u64,
    /// Selected backend state.
    pub upstream: Arc<UpstreamPoolState>,
    probe: bool,
}

impl Drop for SelectedUpstream {
    fn drop(&mut self) {
        self.upstream.in_flight.fetch_sub(1, Ordering::Relaxed);
        if self.probe {
            self.upstream.probe_reserved.store(false, Ordering::Release);
        }
    }
}

type PoolMap = BTreeMap<(String, String), Vec<Arc<UpstreamPoolState>>>;
type CursorMap = BTreeMap<(String, String), Arc<AtomicUsize>>;

#[derive(Debug)]
struct ServiceBulkhead {
    limiter: Bulkhead,
    policy: vaelway_core::config::BulkheadConfig,
    queued: AtomicUsize,
}

struct QueueGuard<'a>(&'a AtomicUsize);
impl Drop for QueueGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Shared L7/L4 health registry and service bulkheads.
#[derive(Debug)]
pub struct HealthRegistry {
    pools: ArcSwap<PoolMap>,
    snapshot: ArcSwap<RuntimeSnapshot>,
    cursor: AtomicUsize,
    bulkheads: ArcSwap<BTreeMap<String, Arc<ServiceBulkhead>>>,
    cursors: ArcSwap<CursorMap>,
    probes: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl HealthRegistry {
    // Freeze membership and policy for a retained engine generation. Mutable endpoint
    // health is shared only when the configuration that governs it is unchanged.
    pub(crate) fn fork(&self, snapshot: Arc<RuntimeSnapshot>) -> Self {
        let next = Self {
            pools: ArcSwap::from(self.pools.load_full()),
            snapshot: ArcSwap::from(self.snapshot.load_full()),
            cursor: AtomicUsize::new(0),
            bulkheads: ArcSwap::from(self.bulkheads.load_full()),
            cursors: ArcSwap::from(self.cursors.load_full()),
            probes: Mutex::new(Vec::new()),
        };
        next.update(snapshot);
        next
    }

    pub(crate) fn follow(&self, generation: &Self) {
        self.pools.store(generation.pools.load_full());
        self.bulkheads.store(generation.bulkheads.load_full());
        self.cursors.store(generation.cursors.load_full());
        self.snapshot.store(generation.snapshot.load_full());
    }

    /// Creates health state from a validated snapshot.
    pub fn new(snapshot: Arc<RuntimeSnapshot>) -> Self {
        crate::install_ring();
        let registry = Self {
            pools: ArcSwap::from_pointee(BTreeMap::new()),
            snapshot: ArcSwap::from(snapshot.clone()),
            cursor: AtomicUsize::new(0),
            bulkheads: ArcSwap::from_pointee(BTreeMap::new()),
            probes: Mutex::new(Vec::new()),
            cursors: ArcSwap::from_pointee(BTreeMap::new()),
        };
        registry.update(snapshot);
        registry
    }

    /// Updates membership, retaining health state for unchanged endpoints.
    pub fn update(&self, snapshot: Arc<RuntimeSnapshot>) {
        let old = self.pools.load();
        let old_snapshot = self.snapshot.load();
        let mut pools = BTreeMap::new();
        let mut bulkheads = BTreeMap::new();
        let old_bulkheads = self.bulkheads.load();
        let old_cursors = self.cursors.load();
        let mut cursors = BTreeMap::new();
        for (name, service) in &snapshot.services {
            for (slot, config) in &service.slots {
                let key = (name.clone(), slot.clone());
                let states = config
                    .upstreams
                    .iter()
                    .map(|target| {
                        old.get(&key)
                            .and_then(|states| {
                                states.iter().find(|s| {
                                    s.target == *target
                                        && s.breaker_config == service.circuit_breaker
                                        && s.passive == service.passive_health
                                        && old_snapshot.services.get(name).is_some_and(
                                            |old_service| {
                                                old_service.protocol == service.protocol
                                                    && old_service.tls_upstream
                                                        == service.tls_upstream
                                                    && old_service.health_check
                                                        == service.health_check
                                            },
                                        )
                                })
                            })
                            .cloned()
                            .unwrap_or_else(|| {
                                Arc::new(UpstreamPoolState::new(
                                    target.clone(),
                                    Some(service),
                                    name,
                                ))
                            })
                    })
                    .collect();
                cursors.insert(
                    key.clone(),
                    old_cursors.get(&key).cloned().unwrap_or_default(),
                );
                pools.insert(key, states);
            }
            if let Some(policy) = &service.bulkhead {
                let limiter = old_bulkheads
                    .get(name)
                    .filter(|old| old.policy == *policy)
                    .cloned()
                    .unwrap_or_else(|| {
                        Arc::new(ServiceBulkhead {
                            limiter: Bulkhead::new(policy.max_in_flight, policy.max_queue),
                            policy: policy.clone(),
                            queued: AtomicUsize::new(0),
                        })
                    });
                bulkheads.insert(name.clone(), limiter);
            }
        }
        for (name, service) in &snapshot.tcp_services {
            let key = (name.clone(), "tcp".into());
            let states = service
                .upstreams
                .iter()
                .map(|t| {
                    old.get(&key)
                        .and_then(|states| states.iter().find(|s| s.target == *t))
                        .cloned()
                        .unwrap_or_else(|| Arc::new(UpstreamPoolState::new(t.clone(), None, name)))
                })
                .collect();
            cursors.insert(
                key.clone(),
                old_cursors.get(&key).cloned().unwrap_or_default(),
            );
            pools.insert(key, states);
        }
        self.pools.store(Arc::new(pools));
        self.bulkheads.store(Arc::new(bulkheads));
        self.cursors.store(Arc::new(cursors));
        self.snapshot.store(snapshot);
    }

    pub(crate) async fn acquire_bulkhead(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<neotales_resilience::Permit>, ()> {
        let Some(bulkhead) = self.bulkheads.load().get(name).cloned() else {
            return Ok(None);
        };
        if let Some(permit) = bulkhead.limiter.try_acquire() {
            return Ok(Some(permit));
        }
        bulkhead
            .queued
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < bulkhead.policy.max_queue).then(|| n + 1)
            })
            .map_err(|_| ())?;
        let _guard = QueueGuard(&bulkhead.queued);
        tokio::time::timeout(timeout, async {
            loop {
                if let Some(permit) = bulkhead.limiter.try_acquire() {
                    return Some(permit);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .map_err(|_| ())
    }

    fn select(
        &self,
        service: &str,
        slot: &str,
        generation: u64,
        lb: LbAlgorithm,
        ip: IpAddr,
        allow: bool,
    ) -> Option<SelectedUpstream> {
        let pools = self.pools.load();
        let candidates: Vec<_> = pools
            .get(&(service.into(), slot.into()))?
            .iter()
            .filter(|s| s.eligible(allow))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let cursors = self.cursors.load();
        let cursor = cursors
            .get(&(service.into(), slot.into()))?
            .fetch_add(1, Ordering::Relaxed);
        let state = match lb {
            LbAlgorithm::RoundRobin => candidates[cursor % candidates.len()],
            LbAlgorithm::LeastConn => *candidates
                .iter()
                .min_by_key(|s| s.in_flight.load(Ordering::Relaxed))?,
            LbAlgorithm::IpHash => {
                let mut hash = DefaultHasher::new();
                ip.hash(&mut hash);
                candidates[usize::try_from(hash.finish() % candidates.len() as u64).ok()?]
            }
            LbAlgorithm::Weighted => {
                let total: u64 = candidates.iter().map(|s| u64::from(s.target.weight)).sum();
                if total == 0 {
                    return None;
                }
                let mut n = cursor as u64 % total;
                *candidates.iter().find(|s| {
                    if n < u64::from(s.target.weight) {
                        true
                    } else {
                        n -= u64::from(s.target.weight);
                        false
                    }
                })?
            }
        };
        let max = state.target.max_conns.unwrap_or(usize::MAX);
        let probe = state.breaker.state() != BreakerState::Closed;
        if probe
            && state
                .probe_reserved
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return None;
        }
        if state
            .in_flight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < max).then(|| n + 1)
            })
            .is_err()
        {
            if probe {
                state.probe_reserved.store(false, Ordering::Release);
            }
            return None;
        }
        Some(SelectedUpstream {
            slot: slot.into(),
            generation,
            upstream: Arc::clone(state),
            probe,
        })
    }

    /// Selects header pin, cookie pin, then weighted slot and healthy backend.
    pub fn select_slot_and_upstream(
        &self,
        service: &CompiledService,
        headers: &HeaderMap,
        ip: IpAddr,
    ) -> Option<SelectedUpstream> {
        if let Some(pin) = &service.slot_pinning {
            let header = pin
                .header
                .as_ref()
                .and_then(|name| headers.get(name))
                .and_then(|v| v.to_str().ok());
            let cookie = pin.cookie.as_ref().and_then(|name| {
                headers
                    .get_all("cookie")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|s| s.split(';'))
                    .filter_map(|s| s.trim().split_once('='))
                    .find(|(key, _)| key == name)
                    .map(|(_, v)| v)
            });
            for slot in [header, cookie].into_iter().flatten() {
                if let Some(config) = service.slots.get(slot)
                    && let Some(selected) = self.select(
                        &service.name,
                        slot,
                        config.generation,
                        service.lb,
                        ip,
                        pin.allow_unhealthy,
                    )
                {
                    return Some(selected);
                }
            }
        }
        let total: usize = service.slots.values().map(|s| usize::from(s.weight)).sum();
        if total == 0 {
            return None;
        }
        let mut cursor = self.cursor.fetch_add(1, Ordering::Relaxed) % total;
        let slot = service.slots.values().find(|s| {
            if cursor < usize::from(s.weight) {
                true
            } else {
                cursor -= usize::from(s.weight);
                false
            }
        })?;
        self.select(
            &service.name,
            &slot.name,
            slot.generation,
            service.lb,
            ip,
            false,
        )
    }

    pub(crate) fn select_tcp(
        &self,
        name: &str,
        lb: LbAlgorithm,
        ip: IpAddr,
    ) -> Option<SelectedUpstream> {
        self.select(name, "tcp", 0, lb, ip, false)
    }

    /// Selects a mirror (shadow) endpoint without recording any outcome,
    /// reserving connections, or mutating breaker/passive-health counters.
    ///
    /// With an explicit `slot`, only that slot is considered (even at weight
    /// `0`); without one, weight-positive (active) slots are considered
    /// first. Healthy endpoints win; if none are healthy, any endpoint in
    /// scope is used as a fallback. Returns `(slot, address)`.
    pub(crate) fn select_mirror_upstream(
        &self,
        service: &CompiledService,
        slot: Option<&str>,
        ip: IpAddr,
    ) -> Option<(String, String)> {
        let pools = self.pools.load();
        let _ = ip;
        let pick = |candidates: &[Arc<UpstreamPoolState>]| -> Option<String> {
            let healthy: Vec<Arc<UpstreamPoolState>> =
                candidates.iter().filter(|s| s.healthy()).cloned().collect();
            let pool: Vec<Arc<UpstreamPoolState>> = if healthy.is_empty() {
                candidates.to_vec()
            } else {
                healthy
            };
            let total = pool.len();
            if total == 0 {
                return None;
            }
            let cursor = self.cursor.fetch_add(1, Ordering::Relaxed);
            Some(pool[cursor % total].target.address.clone())
        };
        if let Some(slot_name) = slot {
            let candidates = pools.get(&(service.name.clone(), slot_name.to_owned()))?;
            if candidates.is_empty() {
                return None;
            }
            return pick(candidates).map(|address| (slot_name.to_owned(), address));
        }
        // Active (weight > 0) slots first; fall back to any slot.
        let active: Vec<&str> = service
            .slots
            .values()
            .filter(|s| s.weight > 0)
            .map(|s| s.name.as_str())
            .collect();
        let scoped: Vec<&str> = if active.is_empty() {
            service.slots.keys().map(String::as_str).collect()
        } else {
            active
        };
        for slot_name in scoped {
            if let Some(candidates) = pools.get(&(service.name.clone(), slot_name.to_owned()))
                && let Some(address) = pick(candidates)
            {
                return Some((slot_name.to_owned(), address));
            }
        }
        None
    }

    /// Detailed health reports for the status provider.
    pub fn reports(&self) -> Vec<ServiceHealthReport> {
        let snapshot = self.snapshot.load();
        let pools = self.pools.load();
        snapshot
            .services
            .values()
            .map(|service| ServiceHealthReport {
                name: service.name.clone(),
                protocol: service.protocol,
                lb: service.lb,
                slots: service
                    .slots
                    .values()
                    .map(|slot| SlotStatusReport {
                        name: slot.name.clone(),
                        weight: slot.weight,
                        generation: slot.generation,
                        upstreams: pools
                            .get(&(service.name.clone(), slot.name.clone()))
                            .into_iter()
                            .flatten()
                            .map(|s| s.report())
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    /// L4 health reports; TCP has no corresponding `UpstreamProtocol` variant in the shared L7 DTO.
    pub fn tcp_health(&self, service: &str) -> Vec<UpstreamHealthReport> {
        self.pools
            .load()
            .get(&(service.into(), "tcp".into()))
            .into_iter()
            .flatten()
            .map(|state| state.report())
            .collect()
    }

    /// Cancels old probe workers and starts probes for the current membership.
    pub fn sync_probes(&self) {
        self.stop_probes();
        let snapshot = self.snapshot.load_full();
        let pools = self.pools.load();
        let mut workers = self.probes.lock().unwrap_or_else(PoisonError::into_inner);
        for ((name, slot), states) in pools.iter() {
            for state in states {
                let http = snapshot
                    .services
                    .get(name)
                    .and_then(|s| s.health_check.clone());
                let tcp = (slot == "tcp")
                    .then(|| {
                        snapshot
                            .tcp_services
                            .get(name)
                            .and_then(|s| s.health_check.clone())
                    })
                    .flatten();
                if http.is_none() && tcp.is_none() {
                    continue;
                }
                let state = state.clone();
                let service = snapshot.services.get(name).cloned();
                workers.push(tokio::spawn(async move {
                    let (interval, timeout, healthy, unhealthy) = http.as_ref().map_or_else(
                        || {
                            let c = tcp.as_ref().expect("TCP health config");
                            (
                                c.interval.0,
                                c.timeout.0,
                                c.healthy_threshold,
                                c.unhealthy_threshold,
                            )
                        },
                        |c| {
                            (
                                c.interval.0,
                                c.timeout.0,
                                c.healthy_threshold,
                                c.unhealthy_threshold,
                            )
                        },
                    );
                    let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(1)));
                    loop {
                        ticker.tick().await;
                        let ok = tokio::time::timeout(timeout, async {
                            if let (Some(config), Some(service)) = (&http, &service) {
                                crate::l7::probe(service, &state.target.address, config).await
                            } else {
                                tokio::net::TcpStream::connect(&state.target.address)
                                    .await
                                    .is_ok_and(|stream| {
                                        let _ = stream.set_nodelay(true);
                                        true
                                    })
                            }
                        })
                        .await
                        .unwrap_or(false);
                        state.probe(ok, healthy, unhealthy);
                    }
                }));
            }
        }
    }

    /// Stops active probes.
    pub fn stop_probes(&self) {
        for worker in self
            .probes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            worker.abort();
        }
    }
}

impl Drop for HealthRegistry {
    fn drop(&mut self) {
        self.stop_probes();
    }
}

#[async_trait::async_trait]
impl SlotHealthChecker for HealthRegistry {
    async fn check_slot_health(&self, service: &str, slot: &str) -> SlotHealthSummary {
        let pools = self.pools.load();
        let states = pools.get(&(service.into(), slot.into()));
        let total = states.map_or(0, Vec::len);
        let healthy = states.into_iter().flatten().filter(|s| s.healthy()).count();
        let open = states
            .into_iter()
            .flatten()
            .filter(|s| s.breaker.state() == BreakerState::Open)
            .count();
        SlotHealthSummary {
            service: service.into(),
            slot: slot.into(),
            total_upstreams: total,
            healthy_upstreams: healthy,
            open_circuit_breakers: open,
            healthy: healthy > 0 && open == 0,
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use vaelway_core::config::{ServiceConfig, UpstreamConfig, VaelwayConfig};

    fn snapshot(address: &str, generation: u64) -> Arc<RuntimeSnapshot> {
        let mut config = VaelwayConfig::default();
        config.services.insert(
            "same-name".into(),
            ServiceConfig {
                upstreams: vec![UpstreamConfig {
                    address: address.into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        Arc::new(RuntimeSnapshot::compile("test", generation, config, &BTreeMap::new()).unwrap())
    }

    #[tokio::test]
    async fn retained_generation_selects_old_membership_after_new_pool_is_published() {
        let a = snapshot("127.0.0.1:9001", 1);
        let b = snapshot("127.0.0.1:9002", 2);
        let registry = Arc::new(HealthRegistry::new(a.clone()));
        let retained = Arc::new(registry.fork(a.clone()));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let request_barrier = barrier.clone();
        let request = tokio::spawn(async move {
            request_barrier.wait().await;
            request_barrier.wait().await;
            retained
                .select_slot_and_upstream(
                    &a.services["same-name"],
                    &HeaderMap::new(),
                    "127.0.0.1".parse().unwrap(),
                )
                .unwrap()
        });
        barrier.wait().await;
        registry.follow(&registry.fork(b.clone()));
        barrier.wait().await;
        let old = request.await.unwrap();
        assert_eq!(old.upstream.target.address, "127.0.0.1:9001");
        let new = registry
            .select_slot_and_upstream(
                &b.services["same-name"],
                &HeaderMap::new(),
                "127.0.0.1".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(new.upstream.target.address, "127.0.0.1:9002");
    }
}
