//! Hard admission bound around the ecosystem GCRA store.

use std::collections::{BTreeMap, hash_map::RandomState};
use std::hash::BuildHasher;
use std::time::{Duration, Instant};

use neotales_resilience::{
    InMemoryRateLimitStore, RateLimitStore, RateLimitStoreError, StoreFuture,
};
use tokio::sync::Mutex;

const MAX_RATE_LIMIT_KEYS: usize = 65_536;
const OVERFLOW: &str = "overflow";

#[derive(Debug)]
pub(crate) struct BoundedRateLimitStore {
    inner: InMemoryRateLimitStore,
    admitted: Mutex<BTreeMap<String, Instant>>,
    hash: RandomState,
    capacity: usize,
}

impl Default for BoundedRateLimitStore {
    fn default() -> Self {
        Self {
            inner: InMemoryRateLimitStore::new(),
            admitted: Mutex::new(BTreeMap::new()),
            hash: RandomState::new(),
            capacity: MAX_RATE_LIMIT_KEYS,
        }
    }
}

impl BoundedRateLimitStore {
    // Randomized fixed-size keys also bound memory per admitted client key.
    async fn key(
        &self,
        key: &str,
        entries: &mut BTreeMap<String, Instant>,
    ) -> Result<String, RateLimitStoreError> {
        let key = format!("{:016x}", self.hash.hash_one(key));
        if entries.contains_key(&key) {
            return Ok(key);
        }
        if entries.len() >= self.capacity - 1 {
            let expired: Vec<_> = entries
                .iter()
                .filter(|(_, deadline)| **deadline <= Instant::now())
                .map(|(key, _)| key.clone())
                .collect();
            for key in expired {
                // Explicit removal keeps the hard ceiling even if the wall clock used by
                // the wrapped store moves backwards relative to our monotonic deadlines.
                self.inner.delete(&key).await?;
                entries.remove(&key);
            }
        }
        if entries.len() >= self.capacity - 1 {
            return Ok(OVERFLOW.into());
        }
        // Admission happens on get, not CAS, so racing new keys cannot exceed the cap.
        entries.insert(key.clone(), Instant::now() + Duration::from_secs(10));
        Ok(key)
    }
}

impl RateLimitStore for BoundedRateLimitStore {
    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> StoreFuture<'a, Result<Option<String>, RateLimitStoreError>> {
        Box::pin(async move {
            let mut entries = self.admitted.lock().await;
            let key = self.key(key, &mut entries).await?;
            self.inner.get(&key).await
        })
    }

    fn compare_and_swap<'a>(
        &'a self,
        key: &'a str,
        current: Option<&'a str>,
        new: String,
        ttl: Duration,
    ) -> StoreFuture<'a, Result<bool, RateLimitStoreError>> {
        Box::pin(async move {
            let mut entries = self.admitted.lock().await;
            let key = self.key(key, &mut entries).await?;
            let swapped = self.inner.compare_and_swap(&key, current, new, ttl).await?;
            if swapped && key != OVERFLOW {
                entries.insert(key, Instant::now() + ttl);
            }
            Ok(swapped)
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Result<(), RateLimitStoreError>> {
        Box::pin(async move {
            let mut entries = self.admitted.lock().await;
            let key = self.key(key, &mut entries).await?;
            // One overflow client must never clear the shared penalty bucket.
            if key != OVERFLOW {
                self.inner.delete(&key).await?;
                entries.remove(&key);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neotales_resilience::{GcraLimit, GcraRateLimiter, RateLimitDecision};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn concurrent_unique_keys_have_a_hard_ceiling_and_share_overflow_quota() {
        let store = BoundedRateLimitStore {
            capacity: 8,
            ..Default::default()
        };
        let limiter = Arc::new(GcraRateLimiter::new(store));
        let allowed = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(17));
        let mut tasks = Vec::new();
        for task in 0..16 {
            let limiter = limiter.clone();
            let allowed = allowed.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                for n in 0..64 {
                    if limiter
                        .attempt(
                            &format!("{task}:{n}"),
                            GcraLimit::per(1, Duration::from_hours(24)).unwrap(),
                        )
                        .await
                        .is_ok_and(|r| matches!(r, RateLimitDecision::Allowed(_)))
                    {
                        allowed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        barrier.wait().await;
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(limiter.store().admitted.lock().await.len(), 7);
        assert_eq!(allowed.load(Ordering::Relaxed), 8);
    }

    #[tokio::test]
    async fn expired_admissions_are_reclaimed_before_overflow_and_delete_cannot_clear_overflow() {
        let store = BoundedRateLimitStore {
            capacity: 2,
            ..Default::default()
        };
        assert!(
            store
                .compare_and_swap("first", None, "old".into(), Duration::ZERO)
                .await
                .unwrap()
        );
        {
            let mut entries = store.admitted.lock().await;
            *entries.values_mut().next().unwrap() = Instant::now();
        }
        assert!(
            store
                .compare_and_swap("second", None, "new".into(), Duration::from_secs(60))
                .await
                .unwrap()
        );
        assert!(
            store
                .compare_and_swap(
                    "overflow-a",
                    None,
                    "penalty".into(),
                    Duration::from_secs(60)
                )
                .await
                .unwrap()
        );
        store.delete("overflow-b").await.unwrap();
        assert_eq!(
            store.get("overflow-c").await.unwrap().as_deref(),
            Some("penalty")
        );
        assert_eq!(store.admitted.lock().await.len(), 1);
    }
}
