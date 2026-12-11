//! A cap on connections that have not yet authenticated (GHSA-crrq-jm9w-rv67).
//!
//! A connection holds descriptors from accept until it authenticates (the SSH listener
//! keeps two per connection: the stream and a duplicate used to cut it), and a client may
//! take any time it likes to identify, exchange keys and log in. The gate bounds how many
//! such connections the process holds at once, so that the descriptors left over always
//! serve the logins that complete. It admits a connection into that phase only while both a
//! process-wide slot and a slot for its source address are free, and refuses it at once
//! otherwise. The slots are held by an [`UnidentifiedGuard`], which frees them when it is
//! dropped: when the connection authenticates, times out, fails, closes or its task panics.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::warn;

/// The most unauthenticated connections the process admits, whatever its open-file limit.
pub const MAX_UNIDENTIFIED_CONNECTIONS: usize = 1024;

/// The most unauthenticated connections one source address may hold at once. Since the slot
/// is held until authentication succeeds, this also bounds the logins one source (an IPv4
/// address, or an IPv6 /64) can have in progress at once, not only its identifications.
/// Fixed at 8, not configurable; raised only if a real host hits it. A refusal at this cap
/// is logged with the source and the cap (see [`UnidentifiedGate::admit`]), so a shared
/// NAT or CI host that reaches it can be told apart from an attack.
pub const MAX_UNIDENTIFIED_PER_SOURCE: usize = 8;

/// The most connections one source address may have holding the web-approval extension of
/// the pre-authentication bound at once. A connection that cannot take one keeps the shorter
/// bound. Fixed, not configurable. Process-wide, at most a quarter of the gate's slots hold
/// it (see [`UnidentifiedGate::web_approval_limit`], at least one), so on any gate of the
/// configured minimum size rounds started with only a username cannot fill it.
pub const MAX_WEB_APPROVAL_PER_SOURCE: usize = 2;

/// The smallest process-wide cap the gate starts with; below it the open-file limit is
/// too low to serve and start-up is refused.
pub const MIN_UNIDENTIFIED_CONNECTIONS: usize = 64;

/// At most one refusal log line per this long, carrying the count refused since the last.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The process-wide cap for a soft open-file limit: a quarter of it. A slot holds two
/// descriptors, so a full gate takes half the limit and authenticated sessions, their
/// targets, the database and the other listeners keep the other half. It is never more
/// than [`MAX_UNIDENTIFIED_CONNECTIONS`]. Refuses a limit too low to give
/// at least [`MIN_UNIDENTIFIED_CONNECTIONS`].
pub fn global_cap_for_open_file_limit(soft_limit: u64) -> Result<usize> {
    let quarter = usize::try_from(soft_limit / 4).unwrap_or(usize::MAX);
    let cap = quarter.min(MAX_UNIDENTIFIED_CONNECTIONS);
    if cap < MIN_UNIDENTIFIED_CONNECTIONS {
        bail!(
            "the open-file limit ({soft_limit}) is too low: a quarter of it ({quarter}) is under the \
             {MIN_UNIDENTIFIED_CONNECTIONS} connections not yet authenticated that Warpgate needs; raise RLIMIT_NOFILE"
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

/// Which cap refused a connection, and the numbers a log line needs to say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    /// "the process" or "one source address".
    cap: &'static str,
    /// The cap's value.
    limit: usize,
    /// The source the refused connection came from, as the gate counts it.
    source: IpAddr,
}

/// The connections holding the web-approval extension.
#[derive(Debug, Default)]
struct WebApprovalHeld {
    per_source: HashMap<IpAddr, usize>,
    total: usize,
}

pub struct UnidentifiedGate {
    global: Arc<Semaphore>,
    global_limit: usize,
    per_source: Mutex<HashMap<IpAddr, usize>>,
    per_source_limit: usize,
    /// The connections holding the web-approval extension, per source and in all.
    web_approval: Mutex<WebApprovalHeld>,
    refused_since_log: AtomicU64,
    last_log: Mutex<Option<Instant>>,
}

/// Holds one connection's global and per-source slots; dropping it frees both, and the
/// web-approval extension if the connection holds it.
pub struct UnidentifiedGuard {
    gate: Arc<UnidentifiedGate>,
    source: IpAddr,
    /// `None` until the extension was asked for; then whether it was granted.
    extension: Mutex<Option<bool>>,
    _permit: OwnedSemaphorePermit,
}

impl UnidentifiedGuard {
    /// Asks for this connection's web-approval extension of the pre-authentication bound,
    /// which at most [`MAX_WEB_APPROVAL_PER_SOURCE`] connections per source, and at most
    /// [`UnidentifiedGate::web_approval_limit`] in all, hold at once. Decided on the first
    /// call and the same answer after; a refusal leaves the connection with the shorter
    /// bound and is logged like an admission refusal: at most once per interval, naming the
    /// source, which cap and its value.
    pub fn request_web_approval_extension(&self) -> bool {
        let mut decided = lock(&self.extension);
        if let Some(granted) = *decided {
            return granted;
        }
        let granted = match self.gate.take_web_approval(self.source) {
            Ok(()) => true,
            Err(refusal) => {
                if let Some(refused) = self.gate.note_refusal() {
                    warn!(
                        refused,
                        cap = refusal.cap,
                        limit = refusal.limit,
                        source = %refusal.source,
                        "Kept the shorter pre-authentication bound at the cap on web-approval extensions"
                    );
                }
                false
            }
        };
        *decided = Some(granted);
        granted
    }
}

impl Drop for UnidentifiedGuard {
    fn drop(&mut self) {
        if *lock(&self.extension) == Some(true) {
            self.gate.release_web_approval(self.source);
        }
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
            global_limit,
            per_source: Mutex::new(HashMap::new()),
            per_source_limit,
            web_approval: Mutex::new(WebApprovalHeld::default()),
            refused_since_log: AtomicU64::new(0),
            last_log: Mutex::new(None),
        })
    }

    /// Admits a connection from `source` into the unidentified phase, or None when the
    /// process or that source is at its cap. A refusal is meant to close the connection
    /// at once; it is logged at most once per interval, naming the source, which cap
    /// (process-wide or per source) and its value, and how many were refused since.
    pub fn admit(self: &Arc<Self>, source: IpAddr) -> Option<UnidentifiedGuard> {
        match self.try_admit(source) {
            Ok(guard) => Some(guard),
            Err(refusal) => {
                if let Some(refused) = self.note_refusal() {
                    warn!(
                        refused,
                        cap = refusal.cap,
                        limit = refusal.limit,
                        source = %refusal.source,
                        "Closed connections at the cap on connections that have not authenticated"
                    );
                }
                None
            }
        }
    }

    fn try_admit(self: &Arc<Self>, source: IpAddr) -> Result<UnidentifiedGuard, Refusal> {
        let source = source_key(source);
        let Ok(permit) = self.global.clone().try_acquire_owned() else {
            return Err(Refusal {
                cap: "the process",
                limit: self.global_limit,
                source,
            });
        };
        {
            let mut per_source = lock(&self.per_source);
            let held = per_source.entry(source).or_insert(0);
            if *held >= self.per_source_limit {
                // The entry just made for a source holding nothing is not kept.
                if *held == 0 {
                    per_source.remove(&source);
                }
                return Err(Refusal {
                    cap: "one source address",
                    limit: self.per_source_limit,
                    source,
                });
            }
            *held += 1;
        }
        Ok(UnidentifiedGuard {
            gate: self.clone(),
            source,
            extension: Mutex::new(None),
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

    /// The most connections, process-wide, that hold the web-approval extension at once:
    /// a quarter of the gate's slots, and at least one.
    pub fn web_approval_limit(&self) -> usize {
        (self.global_limit / 4).max(1)
    }

    fn take_web_approval(&self, source: IpAddr) -> Result<(), Refusal> {
        let limit = self.web_approval_limit();
        let mut held = lock(&self.web_approval);
        if held.total >= limit {
            return Err(Refusal {
                cap: "web-approval extensions in the process",
                limit,
                source,
            });
        }
        let count = held.per_source.get(&source).copied().unwrap_or(0);
        if count >= MAX_WEB_APPROVAL_PER_SOURCE {
            return Err(Refusal {
                cap: "web-approval extensions from one source address",
                limit: MAX_WEB_APPROVAL_PER_SOURCE,
                source,
            });
        }
        held.per_source.insert(source, count + 1);
        held.total += 1;
        Ok(())
    }

    fn release_web_approval(&self, source: IpAddr) {
        let mut held = lock(&self.web_approval);
        if let Some(count) = held.per_source.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.per_source.remove(&source);
            }
            held.total = held.total.saturating_sub(1);
        }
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

    /// Counts a refusal. Returns the number refused since the last report when it is time to
    /// log one (at most once per interval), else None.
    fn note_refusal(&self) -> Option<u64> {
        self.refused_since_log.fetch_add(1, Ordering::Relaxed);
        let mut last = lock(&self.last_log);
        let now = Instant::now();
        if last.is_some_and(|at| now.duration_since(at) < REFUSAL_LOG_INTERVAL) {
            return None;
        }
        *last = Some(now);
        Some(self.refused_since_log.swap(0, Ordering::Relaxed))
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

    #[test]
    fn a_refusal_names_the_source_the_cap_and_its_value() {
        let gate = UnidentifiedGate::new(100, 3);
        let _held: Vec<_> = (0..3).map(|_| gate.admit(ip(1)).unwrap()).collect();
        let refusal = gate.try_admit(ip(1)).err().unwrap();
        assert_eq!(
            refusal,
            Refusal {
                cap: "one source address",
                limit: 3,
                source: ip(1),
            }
        );

        let gate = UnidentifiedGate::new(1, 8);
        let _a = gate.admit(ip(1)).unwrap();
        let refusal = gate.try_admit(ip(2)).err().unwrap();
        assert_eq!(
            refusal,
            Refusal {
                cap: "the process",
                limit: 1,
                source: ip(2),
            }
        );
    }

    #[test]
    fn an_ipv6_refusal_names_the_slash_64_it_is_counted_under() {
        let gate = UnidentifiedGate::new(100, 1);
        let host: IpAddr = "2001:db8:1:2::5".parse().unwrap();
        let _held = gate.admit(host).unwrap();
        let refusal = gate
            .try_admit("2001:db8:1:2::99".parse().unwrap())
            .err()
            .unwrap();
        assert_eq!(refusal.source, "2001:db8:1:2::".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn refusal_reports_are_rate_bounded_and_carry_the_count() {
        let gate = UnidentifiedGate::new(1, 1);
        // The first refusal reports at once; the rest within the interval stay quiet.
        assert_eq!(gate.note_refusal(), Some(1));
        assert_eq!(gate.note_refusal(), None);
        assert_eq!(gate.note_refusal(), None);
        // Once the interval has passed, the next report carries what was refused since.
        *lock(&gate.last_log) = Instant::now().checked_sub(REFUSAL_LOG_INTERVAL * 2);
        assert_eq!(gate.note_refusal(), Some(3));
    }

    #[test]
    fn at_most_two_connections_per_source_hold_the_web_approval_extension() {
        let gate = UnidentifiedGate::new(100, 8);
        let first = gate.admit(ip(1)).unwrap();
        let second = gate.admit(ip(1)).unwrap();
        let third = gate.admit(ip(1)).unwrap();
        assert!(first.request_web_approval_extension());
        assert!(second.request_web_approval_extension());
        assert!(!third.request_web_approval_extension());
        // The answer is decided once, and a refused connection does not free anyone's.
        assert!(first.request_web_approval_extension());
        assert!(!third.request_web_approval_extension());
        drop(third);
        let fourth = gate.admit(ip(1)).unwrap();
        assert!(!fourth.request_web_approval_extension());
        // One holder going away frees its share for the next connection to ask; a connection
        // already refused stays refused.
        drop(first);
        let fifth = gate.admit(ip(1)).unwrap();
        assert!(fifth.request_web_approval_extension());
        assert!(!fourth.request_web_approval_extension());
        // Another source is unaffected.
        let other = gate.admit(ip(2)).unwrap();
        assert!(other.request_web_approval_extension());
        drop((second, fourth, fifth, other));
        assert!(lock(&gate.web_approval).per_source.is_empty());
        assert_eq!(lock(&gate.web_approval).total, 0);
    }

    #[test]
    fn at_most_a_quarter_of_the_gate_holds_the_web_approval_extension() {
        // A gate of 8 slots: 2 extensions in all, whatever the sources.
        let gate = UnidentifiedGate::new(8, 8);
        assert_eq!(gate.web_approval_limit(), 2);
        let a = gate.admit(ip(1)).unwrap();
        let b = gate.admit(ip(2)).unwrap();
        let c = gate.admit(ip(3)).unwrap();
        assert!(a.request_web_approval_extension());
        assert!(b.request_web_approval_extension());
        assert!(!c.request_web_approval_extension());
        assert_eq!(
            gate.take_web_approval(source_key(ip(4)))
                .err()
                .map(|r| r.cap),
            Some("web-approval extensions in the process")
        );
        // A holder going away frees a share for a connection that has not yet asked.
        drop(a);
        let d = gate.admit(ip(4)).unwrap();
        assert!(d.request_web_approval_extension());
        drop((b, c, d));
        assert_eq!(lock(&gate.web_approval).total, 0);
        // The limit is at least one, for the smallest gate.
        assert_eq!(UnidentifiedGate::new(1, 1).web_approval_limit(), 1);
    }

    #[test]
    fn a_connection_that_never_asked_holds_no_extension() {
        let gate = UnidentifiedGate::new(100, 8);
        let a = gate.admit(ip(1)).unwrap();
        drop(a);
        assert!(lock(&gate.web_approval).per_source.is_empty());
        assert_eq!(lock(&gate.web_approval).total, 0);
    }
}
