//! The decision cache.
//!
//! The key is the SHA-256 digest of the AuthZEN evaluation request exactly as
//! portero would send it (see [`crate::mapping::Evaluation`]): subject type,
//! id and selected properties, action, resource and context. Two requests
//! share an entry only if the PDP would have been asked the same question.
//! A cryptographic hash keeps a caller from crafting a request whose key
//! collides with another subject's cached allow.
//!
//! Allows and denies have separate TTLs; a TTL of zero turns caching off
//! for that kind of decision. PDP errors are never cached. The cache holds
//! at most `capacity` entries; when it is full, expired entries go first,
//! then the oldest insertion.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};

/// A cache key: SHA-256 of the canonical evaluation request.
pub type Key = [u8; 32];

/// Headers to add to an allowed request: `(name, value)`.
pub type Headers = Arc<[(String, String)]>;

/// A cached decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cached {
    /// Whether the PDP allowed the request.
    pub allowed: bool,
    /// Headers derived from the decision, for an allow.
    pub headers: Headers,
}

struct Entry {
    cached: Cached,
    expires: Instant,
    seq: u64,
}

struct Inner {
    map: HashMap<Key, Entry>,
    order: VecDeque<(Key, u64)>,
    seq: u64,
}

/// Cache settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The most entries held.
    pub capacity: usize,
    /// How long an allow is reused.
    pub allow_ttl: Duration,
    /// How long a deny is reused.
    pub deny_ttl: Duration,
}

/// A bounded, in-memory decision cache.
pub struct DecisionCache {
    settings: Settings,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for DecisionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionCache")
            .field("settings", &self.settings)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

struct HashWriter<'a>(&'a mut Sha256);

impl io::Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The cache key of `request`: SHA-256 over its JSON serialization, written
/// straight into the hasher without an intermediate buffer.
///
/// # Errors
///
/// If `request` fails to serialize; the caller then skips the cache.
pub fn key_of<T: Serialize>(request: &T) -> Result<Key, serde_json::Error> {
    let mut hasher = Sha256::new();
    serde_json::to_writer(HashWriter(&mut hasher), request)?;
    Ok(hasher.finalize().into())
}

impl DecisionCache {
    /// An empty cache.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            inner: Mutex::new(Inner {
                map: HashMap::with_capacity(settings.capacity.min(1 << 16)),
                order: VecDeque::new(),
                seq: 0,
            }),
        }
    }

    /// Whether either kind of decision is cached at all.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.settings.capacity > 0
            && (!self.settings.allow_ttl.is_zero() || !self.settings.deny_ttl.is_zero())
    }

    /// The number of entries, expired ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |i| i.map.len())
    }

    /// Whether the cache holds no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The live entry for `key` at `now`. An expired entry is removed.
    #[must_use]
    pub fn get(&self, key: &Key, now: Instant) -> Option<Cached> {
        // A poisoned lock is a miss: the PDP is asked instead.
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.map.get(key)?;
        if entry.expires > now {
            return Some(entry.cached.clone());
        }
        inner.map.remove(key);
        None
    }

    /// Stores a decision made at `now`.
    pub fn insert(&self, key: Key, cached: Cached, now: Instant) {
        let ttl = if cached.allowed {
            self.settings.allow_ttl
        } else {
            self.settings.deny_ttl
        };
        if ttl.is_zero() || self.settings.capacity == 0 {
            return;
        }
        let Some(expires) = now.checked_add(ttl) else {
            return;
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if !inner.map.contains_key(&key) && inner.map.len() >= self.settings.capacity {
            inner.map.retain(|_, e| e.expires > now);
            while inner.map.len() >= self.settings.capacity {
                let Some((old, seq)) = inner.order.pop_front() else {
                    break;
                };
                if inner.map.get(&old).is_some_and(|e| e.seq == seq) {
                    inner.map.remove(&old);
                }
            }
        }
        inner.seq += 1;
        let seq = inner.seq;
        inner.order.push_back((key, seq));
        // Keep the order queue from growing past the map by much when the
        // same keys are refreshed over and over.
        if inner.order.len() > self.settings.capacity.saturating_mul(2) {
            let Inner { map, order, .. } = &mut *inner;
            order.retain(|(k, s)| map.get(k).is_some_and(|e| e.seq == *s));
        }
        inner.map.insert(
            key,
            Entry {
                cached,
                expires,
                seq,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(capacity: usize) -> DecisionCache {
        DecisionCache::new(Settings {
            capacity,
            allow_ttl: Duration::from_secs(10),
            deny_ttl: Duration::from_secs(2),
        })
    }

    fn decision(allowed: bool) -> Cached {
        Cached {
            allowed,
            headers: Arc::from([]),
        }
    }

    #[test]
    fn allow_and_deny_expire_on_their_own_ttl() {
        let c = cache(8);
        let t0 = Instant::now();
        c.insert([1; 32], decision(true), t0);
        c.insert([2; 32], decision(false), t0);
        assert_eq!(
            c.get(&[1; 32], t0 + Duration::from_secs(1)),
            Some(decision(true))
        );
        assert_eq!(
            c.get(&[2; 32], t0 + Duration::from_secs(1)),
            Some(decision(false))
        );
        assert_eq!(c.get(&[2; 32], t0 + Duration::from_secs(2)), None);
        assert_eq!(
            c.get(&[1; 32], t0 + Duration::from_secs(9)),
            Some(decision(true))
        );
        assert_eq!(c.get(&[1; 32], t0 + Duration::from_secs(10)), None);
        assert!(c.is_empty());
    }

    #[test]
    fn stays_bounded() {
        let c = cache(3);
        let t0 = Instant::now();
        for i in 0..10u8 {
            c.insert([i; 32], decision(true), t0);
            assert!(c.len() <= 3);
        }
        assert_eq!(c.get(&[9; 32], t0), Some(decision(true)));
        assert_eq!(c.get(&[0; 32], t0), None);
        // Refreshing one key many times does not grow the order queue
        // without bound.
        for _ in 0..100 {
            c.insert([9; 32], decision(true), t0);
        }
        assert!(c.inner.lock().unwrap().order.len() <= 6);
    }

    #[test]
    fn zero_ttl_disables_that_kind() {
        let c = DecisionCache::new(Settings {
            capacity: 8,
            allow_ttl: Duration::from_secs(5),
            deny_ttl: Duration::ZERO,
        });
        let t0 = Instant::now();
        c.insert([1; 32], decision(false), t0);
        assert_eq!(c.get(&[1; 32], t0), None);
        assert!(c.enabled());
        let off = DecisionCache::new(Settings {
            capacity: 0,
            allow_ttl: Duration::from_secs(5),
            deny_ttl: Duration::from_secs(5),
        });
        off.insert([1; 32], decision(true), t0);
        assert!(!off.enabled());
        assert_eq!(off.get(&[1; 32], t0), None);
    }

    #[test]
    fn key_follows_the_serialization() {
        let a = key_of(&serde_json::json!({"subject":{"type":"identity","id":"alice"}})).unwrap();
        let b = key_of(&serde_json::json!({"subject":{"type":"identity","id":"bob"}})).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            a,
            key_of(&serde_json::json!({"subject":{"type":"identity","id":"alice"}})).unwrap()
        );
    }
}
