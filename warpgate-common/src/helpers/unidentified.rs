//! A cap on connections that have not yet identified themselves (GHSA-crrq-jm9w-rv67).
//!
//! An unauthenticated client can open a connection, send a byte and stall before it
//! finishes the protocol's opening line (SSH's `SSH-2.0-...`). Each such connection holds
//! a descriptor; with no overall limit, enough of them run the listener out of descriptors
//! and nobody can log in. The gate admits a connection into that phase only while both a
//! process-wide slot and a slot for its source address are free, and refuses it at once
//! otherwise. The slots are held by an [`UnidentifiedGuard`], which frees them when it is
//! dropped: when the connection identifies, times out, fails, closes or its task panics.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::warn;

/// The most unidentified connections the process admits, whatever its open-file limit.
pub const MAX_UNIDENTIFIED_CONNECTIONS: usize = 1024;

/// The most unidentified connections one source address may hold at once.
pub const MAX_UNIDENTIFIED_PER_SOURCE: usize = 8;

/// The smallest process-wide cap the gate starts with; below it the open-file limit is
/// too low to serve and start-up is refused.
pub const MIN_UNIDENTIFIED_CONNECTIONS: usize = 64;

/// At most one refusal log line per this long, carrying the count refused since the last.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The process-wide cap for a soft open-file limit: a quarter of it, so that identified
/// sessions, their targets, the database and the other listeners keep three quarters,
/// and never more than [`MAX_UNIDENTIFIED_CONNECTIONS`]. Refuses a limit too low to give
/// at least [`MIN_UNIDENTIFIED_CONNECTIONS`].
pub fn global_cap_for_open_file_limit(soft_limit: u64) -> Result<usize> {
    let quarter = usize::try_from(soft_limit / 4).unwrap_or(usize::MAX);
    let cap = quarter.min(MAX_UNIDENTIFIED_CONNECTIONS);
    if cap < MIN_UNIDENTIFIED_CONNECTIONS {
        bail!(
            "the open-file limit ({soft_limit}) is too low: a quarter of it ({quarter}) is under the \
             {MIN_UNIDENTIFIED_CONNECTIONS} connections waiting to identify that Warpgate needs; raise RLIMIT_NOFILE"
        );
    }
    Ok(cap)
}

/// The process's soft open-file limit.
pub fn open_file_soft_limit() -> Result<u64> {
    let (soft, _hard) = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)?;
    Ok(soft)
}

/// The key one source's slots are counted under: an IPv4-mapped IPv6 address as its IPv4
/// address, and any other IPv6 address as its /64, since one client is usually handed a
/// whole /64 and could otherwise take a slot set per address in it.
pub fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
    }
}

pub struct UnidentifiedGate {
    global: Arc<Semaphore>,
    per_source: Mutex<HashMap<IpAddr, usize>>,
    per_source_limit: usize,
    refused_since_log: AtomicU64,
    last_log: Mutex<Option<Instant>>,
}

/// Holds one connection's global and per-source slots; dropping it frees both.
pub struct UnidentifiedGuard {
    gate: Arc<UnidentifiedGate>,
    source: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Drop for UnidentifiedGuard {
    fn drop(&mut self) {
        self.gate.release(self.source);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while the map was held cannot leave a count half-written: every change
    // under the lock is one increment or one decrement.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl UnidentifiedGate {
    pub fn new(global_limit: usize, per_source_limit: usize) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(global_limit)),
            per_source: Mutex::new(HashMap::new()),
            per_source_limit,
            refused_since_log: AtomicU64::new(0),
            last_log: Mutex::new(None),
        })
    }

    /// Admits a connection from `source` into the unidentified phase, or None when the
    /// process or that source is at its cap. A refusal is meant to close the connection
    /// at once; it is logged at most once per interval.
    pub fn admit(self: &Arc<Self>, source: IpAddr) -> Option<UnidentifiedGuard> {
        let source = source_key(source);
        let Ok(permit) = self.global.clone().try_acquire_owned() else {
            self.note_refusal("the process");
            return None;
        };
        {
            let mut per_source = lock(&self.per_source);
            let held = per_source.entry(source).or_insert(0);
            if *held >= self.per_source_limit {
                drop(per_source);
                drop(permit);
                self.note_refusal("one source address");
                return None;
            }
            *held += 1;
        }
        Some(UnidentifiedGuard {
            gate: self.clone(),
            source,
            _permit: permit,
        })
    }

    /// Slots free process-wide.
    pub fn available(&self) -> usize {
        self.global.available_permits()
    }

    /// Slots `source` holds.
    pub fn held_by(&self, source: IpAddr) -> usize {
        lock(&self.per_source)
            .get(&source_key(source))
            .copied()
            .unwrap_or(0)
    }

    fn release(&self, source: IpAddr) {
        let mut per_source = lock(&self.per_source);
        if let Some(held) = per_source.get_mut(&source) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                per_source.remove(&source);
            }
        }
    }

    fn note_refusal(&self, which: &str) {
        self.refused_since_log.fetch_add(1, Ordering::Relaxed);
        let mut last = lock(&self.last_log);
        let now = Instant::now();
        if last.is_some_and(|at| now.duration_since(at) < REFUSAL_LOG_INTERVAL) {
            return;
        }
        *last = Some(now);
        let refused = self.refused_since_log.swap(0, Ordering::Relaxed);
        warn!(
            refused,
            cap = which,
            "Closed connections at the cap on connections waiting to identify"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    #[test]
    fn one_source_cannot_take_more_than_its_share() {
        let gate = UnidentifiedGate::new(100, 3);
        let held: Vec<_> = (0..3).map(|_| gate.admit(ip(1)).unwrap()).collect();
        assert!(gate.admit(ip(1)).is_none());
        // Another source still gets in, and the refused one took no global slot.
        assert!(gate.admit(ip(2)).is_some());
        assert_eq!(gate.available(), 97);
        drop(held);
        assert_eq!(gate.held_by(ip(1)), 0);
        assert!(gate.admit(ip(1)).is_some());
    }

    #[test]
    fn the_process_cap_holds_across_sources() {
        let gate = UnidentifiedGate::new(2, 8);
        let _a = gate.admit(ip(1)).unwrap();
        let _b = gate.admit(ip(2)).unwrap();
        assert!(gate.admit(ip(3)).is_none());
        // A refusal at the process cap leaves no per-source count behind.
        assert_eq!(gate.held_by(ip(3)), 0);
    }

    #[test]
    fn a_guard_dropped_by_a_panicking_task_frees_its_slots() {
        let gate = UnidentifiedGate::new(1, 1);
        let guard = gate.admit(ip(1)).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = guard;
            std::panic::resume_unwind(Box::new("the connection's task panics"));
        }));
        assert!(result.is_err());
        assert_eq!(gate.available(), 1);
        assert_eq!(gate.held_by(ip(1)), 0);
        assert!(gate.admit(ip(1)).is_some());
    }

    /// The same through a spawned task, as the SSH server holds the guard: a panicking
    /// connection task frees its slots and a fresh connection is admitted.
    #[tokio::test]
    async fn a_spawned_connection_task_that_panics_frees_its_slots() {
        let gate = UnidentifiedGate::new(1, 1);
        let guard = gate.admit(ip(1)).unwrap();
        assert!(gate.admit(ip(2)).is_none(), "the process cap is full");
        let task = tokio::spawn(async move {
            let _guard = guard;
            std::panic::resume_unwind(Box::new("the connection's task panics"));
        });
        assert!(task.await.unwrap_err().is_panic());
        assert_eq!(gate.available(), 1);
        assert_eq!(gate.held_by(ip(1)), 0);
        assert!(gate.admit(ip(2)).is_some());
    }

    #[test]
    fn ipv6_sources_share_a_slot_set_per_64_and_mapped_ipv4_counts_as_ipv4() {
        let gate = UnidentifiedGate::new(100, 2);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let _a = gate.admit(a).unwrap();
        let _b = gate.admit(b).unwrap();
        assert!(gate.admit(a).is_none(), "the /64 is at its cap");
        assert!(gate.admit(other).is_some(), "another /64 is not");

        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let _m = gate.admit(mapped).unwrap();
        let _v4 = gate.admit(ip(1)).unwrap();
        assert!(
            gate.admit(ip(1)).is_none(),
            "the mapped and plain forms share one count"
        );
        assert_eq!(gate.held_by(mapped), 2);
    }

    #[test]
    fn the_cap_follows_the_open_file_limit() {
        assert_eq!(
            global_cap_for_open_file_limit(1_048_576).unwrap(),
            MAX_UNIDENTIFIED_CONNECTIONS
        );
        assert_eq!(global_cap_for_open_file_limit(1024).unwrap(), 256);
        assert_eq!(global_cap_for_open_file_limit(256).unwrap(), 64);
        assert!(global_cap_for_open_file_limit(255).is_err());
        assert!(global_cap_for_open_file_limit(0).is_err());
    }

    #[test]
    fn this_process_has_a_readable_limit() {
        assert!(open_file_soft_limit().unwrap() > 0);
    }
}
