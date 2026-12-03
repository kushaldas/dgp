//! Process-local admission control for unauthenticated OAuth and federation work.
//!
//! These bounds protect one application process's outbound connections, workers
//! and database pool before any client is authenticated. They are deliberately
//! in memory: no state is written for requests that are rejected, and every
//! structure has a fixed capacity so admission control cannot itself grow
//! without bound. Each replica enforces its own limits.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// Collapse an IPv6 peer to its /64 so one allocation cannot rotate around a bucket.
pub(super) fn peer_key(peer: Option<IpAddr>) -> String {
    match peer {
        Some(IpAddr::V4(address)) => address.to_string(),
        Some(IpAddr::V6(address)) => match address.to_ipv4_mapped() {
            Some(mapped) => mapped.to_string(),
            None => {
                let s = address.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        None => "unknown".into(),
    }
}

/// Fixed-window counters with a bounded number of live buckets.
pub(super) struct Window {
    limit: u32,
    period: Duration,
    capacity: usize,
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Window {
    pub(super) fn new(limit: u32, period: Duration, capacity: usize) -> Self {
        Self {
            limit,
            period,
            capacity,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Count one request in `key`'s current window, refusing once it is exhausted.
    pub(super) fn admit(&self, key: &str) -> bool {
        self.admit_at(key, Instant::now())
    }

    fn admit_at(&self, key: &str, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if !buckets.contains_key(key) && buckets.len() >= self.capacity {
            buckets.retain(|_, (start, _)| now.duration_since(*start) < self.period);
            // Every tracked caller is still inside its window. Refuse new callers
            // rather than forgetting existing counts.
            if buckets.len() >= self.capacity {
                return false;
            }
        }
        let entry = buckets.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.period {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// Short-lived membership set, used to remember recent resolution failures.
pub(super) struct Expiring {
    ttl: Duration,
    capacity: usize,
    entries: Mutex<HashMap<String, Instant>>,
}

impl Expiring {
    pub(super) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn contains(&self, key: &str) -> bool {
        self.contains_at(key, Instant::now())
    }

    fn contains_at(&self, key: &str, now: Instant) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        match entries.get(key) {
            Some(expiry) if *expiry > now => true,
            Some(_) => {
                entries.remove(key);
                false
            }
            None => false,
        }
    }

    pub(super) fn insert(&self, key: &str) {
        self.insert_at(key, Instant::now());
    }

    fn insert_at(&self, key: &str, now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries.contains_key(key) && entries.len() >= self.capacity {
            entries.retain(|_, expiry| *expiry > now);
            // A full cache only loses an optimization; the rate limits still apply.
            if entries.len() >= self.capacity {
                return;
            }
        }
        entries.insert(key.to_owned(), now + self.ttl);
    }
}

/// Non-blocking concurrency cap: callers over the limit are refused, not queued.
pub(super) struct Gate {
    limit: usize,
    active: AtomicUsize,
}

/// Releases one gate slot when dropped, including when a request future is cancelled.
pub(super) struct Permit<'a>(&'a AtomicUsize);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Gate {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            limit,
            active: AtomicUsize::new(0),
        }
    }

    pub(super) fn try_acquire(&self) -> Option<Permit<'_>> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.limit).then_some(active + 1)
            })
            .ok()
            .map(|_| Permit(&self.active))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_peers_share_their_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(peer_key(Some(a)), peer_key(Some(b)));
        assert_ne!(peer_key(Some(a)), peer_key(Some(c)));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(peer_key(Some(mapped)), "192.0.2.7");
        assert_eq!(peer_key(None), "unknown");
    }

    #[test]
    fn window_limits_each_key_and_resets_after_its_period() {
        let window = Window::new(2, Duration::from_secs(60), 16);
        let start = Instant::now();
        assert!(window.admit_at("a", start));
        assert!(window.admit_at("a", start));
        assert!(!window.admit_at("a", start));
        assert!(window.admit_at("b", start));
        assert!(window.admit_at("a", start + Duration::from_secs(60)));
    }

    #[test]
    fn window_capacity_refuses_new_keys_until_old_windows_expire() {
        let window = Window::new(10, Duration::from_secs(60), 2);
        let start = Instant::now();
        assert!(window.admit_at("a", start));
        assert!(window.admit_at("b", start));
        assert!(!window.admit_at("c", start));
        // Existing callers keep their own counts while the table is full.
        assert!(window.admit_at("a", start));
        assert!(window.admit_at("c", start + Duration::from_secs(61)));
    }

    #[test]
    fn negative_cache_expires_and_stays_bounded() {
        let cache = Expiring::new(Duration::from_secs(30), 2);
        let start = Instant::now();
        cache.insert_at("a", start);
        cache.insert_at("b", start);
        cache.insert_at("c", start);
        assert!(cache.contains_at("a", start));
        assert!(!cache.contains_at("c", start));
        assert!(!cache.contains_at("a", start + Duration::from_secs(30)));
        cache.insert_at("c", start + Duration::from_secs(31));
        assert!(cache.contains_at("c", start + Duration::from_secs(31)));
    }

    #[test]
    fn gate_refuses_over_limit_and_releases_on_drop() {
        let gate = Gate::new(2);
        let first = gate.try_acquire().unwrap();
        let second = gate.try_acquire().unwrap();
        assert!(gate.try_acquire().is_none());
        drop(first);
        let third = gate.try_acquire().unwrap();
        assert!(gate.try_acquire().is_none());
        drop((second, third));
        assert!(gate.try_acquire().is_some());
    }
}
