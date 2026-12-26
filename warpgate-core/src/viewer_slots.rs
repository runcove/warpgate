//! One viewer socket per desktop: a per-node registry of the WebSocket that
//! holds each viewer slot, keyed by the target alone. The request path is no
//! part of the key: a path has many spellings, and each would be a slot of its
//! own.
//!
//! A slot is claimed after the request is fully admitted. A claim on a free
//! slot succeeds. A claim by the user who holds the slot takes it over: the
//! old socket is cancelled, and the claim waits (for a bounded time) for the
//! old socket's guard to drop before it succeeds, so two sockets are never
//! live at once. A claim by any other user is refused as [`Busy`], whatever
//! that user's roles.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;
pub use tokio_util::sync::CancellationToken;
use warpgate_common::{TargetId, TargetSessionId, UserId};

/// How long a takeover waits for the old socket to let go of its slot.
pub const TAKEOVER_WAIT: Duration = Duration::from_secs(5);

/// At most one refusal is logged per user and target in this window.
pub const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);

/// A slot: the target. One live WebSocket per target, whatever its path.
pub type ViewerKey = TargetId;

/// The slot is held by someone else, or its holder did not let go in time.
#[derive(Debug, PartialEq, Eq)]
pub struct Busy;

/// Who holds a slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewerOwner {
    pub user_id: UserId,
    pub session_id: TargetSessionId,
    pub client_ip: Option<String>,
    /// Whether this claim may take a held slot over from the same user. Only a
    /// full sign-in may: a ticket is a bearer secret with no second factor, so
    /// a ticket session claims only a free slot.
    pub may_take_over: bool,
}

struct Slot {
    owner: ViewerOwner,
    generation: u64,
    cancel: CancellationToken,
}

/// A panic elsewhere must not keep a slot held for good: a poisoned lock is
/// used as is.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Inner {
    slots: Mutex<HashMap<ViewerKey, Slot>>,
    next_generation: AtomicU64,
    released: Notify,
    /// When a refusal of (user, target) was last logged.
    refusals_logged: Mutex<HashMap<(UserId, TargetId), std::time::Instant>>,
}

/// This node's viewer slots.
#[derive(Clone, Default)]
pub struct ViewerSlots {
    inner: Arc<Inner>,
}

/// Keeps a slot claimed until it is dropped. The drop frees the slot only
/// while the slot is still this claim's generation, so a late drop of an old
/// socket never frees its successor's slot.
pub struct ViewerGuard {
    slots: ViewerSlots,
    key: ViewerKey,
    generation: u64,
    taken_over: Option<ViewerOwner>,
}

impl ViewerGuard {
    /// The owner this claim took the slot from, if it was a takeover.
    pub const fn taken_over(&self) -> Option<&ViewerOwner> {
        self.taken_over.as_ref()
    }
}

impl Drop for ViewerGuard {
    fn drop(&mut self) {
        {
            let mut slots = lock(&self.slots.inner.slots);
            if slots
                .get(&self.key)
                .is_some_and(|slot| slot.generation == self.generation)
            {
                slots.remove(&self.key);
            }
        }
        self.slots.inner.released.notify_waiters();
    }
}

impl ViewerSlots {
    /// Claims the slot `key` for `owner`, waiting up to [`TAKEOVER_WAIT`] for
    /// the same user's old socket to let go. `cancel` is what ends this
    /// socket if a later claim by the same user takes the slot over.
    pub async fn claim(
        &self,
        key: ViewerKey,
        owner: ViewerOwner,
        cancel: CancellationToken,
    ) -> Result<ViewerGuard, Busy> {
        self.claim_within(key, owner, cancel, TAKEOVER_WAIT).await
    }

    /// [`Self::claim`] with the takeover wait given.
    pub async fn claim_within(
        &self,
        key: ViewerKey,
        owner: ViewerOwner,
        cancel: CancellationToken,
        wait: Duration,
    ) -> Result<ViewerGuard, Busy> {
        let deadline = Instant::now() + wait;
        let mut taken_over = None;
        loop {
            // Listen before looking, so a release between the two is not lost.
            let released = self.inner.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();

            {
                let mut slots = lock(&self.inner.slots);
                match slots.get(&key) {
                    None => {
                        let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed);
                        slots.insert(
                            key,
                            Slot {
                                owner,
                                generation,
                                cancel,
                            },
                        );
                        return Ok(ViewerGuard {
                            slots: self.clone(),
                            key,
                            generation,
                            taken_over,
                        });
                    }
                    Some(slot) if slot.owner.user_id != owner.user_id || !owner.may_take_over => {
                        return Err(Busy);
                    }
                    Some(slot) => {
                        slot.cancel.cancel();
                        taken_over.get_or_insert_with(|| slot.owner.clone());
                    }
                }
            }

            if tokio::time::timeout_at(deadline, released).await.is_err() {
                return Err(Busy);
            }
        }
    }

    /// Whether a refusal of `user_id` on `target_id` should be logged now:
    /// true at most once per [`REFUSAL_LOG_WINDOW`], and records it if so.
    pub fn refusal_due(&self, user_id: UserId, target_id: TargetId) -> bool {
        self.refusal_due_at(user_id, target_id, std::time::Instant::now())
    }

    fn refusal_due_at(
        &self,
        user_id: UserId,
        target_id: TargetId,
        now: std::time::Instant,
    ) -> bool {
        let mut logged = lock(&self.inner.refusals_logged);
        logged.retain(|_, at| now.saturating_duration_since(*at) < REFUSAL_LOG_WINDOW);
        if logged.contains_key(&(user_id, target_id)) {
            return false;
        }
        logged.insert((user_id, target_id), now);
        true
    }

    /// Who holds `key` now, if anyone.
    pub fn owner(&self, key: &ViewerKey) -> Option<ViewerOwner> {
        lock(&self.inner.slots)
            .get(key)
            .map(|slot| slot.owner.clone())
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    const ALICE: UserId = UserId(Uuid::from_u128(1));
    const BOB: UserId = UserId(Uuid::from_u128(2));
    const DESKTOP: TargetId = TargetId(Uuid::from_u128(10));

    fn key() -> ViewerKey {
        DESKTOP
    }

    fn owner(user_id: UserId, session: u128) -> ViewerOwner {
        ViewerOwner {
            user_id,
            session_id: TargetSessionId(Uuid::from_u128(session)),
            client_ip: Some(format!("192.0.2.{session}")),
            may_take_over: true,
        }
    }

    /// Drops `guard` once `cancel` fires, as a socket's pump does.
    fn release_on_cancel(cancel: CancellationToken, guard: ViewerGuard, delay: Duration) {
        tokio::spawn(async move {
            cancel.cancelled().await;
            tokio::time::sleep(delay).await;
            drop(guard);
        });
    }

    /// A free slot is claimed, and a claim by another user is refused while
    /// it is held; dropping the guard frees it.
    #[tokio::test]
    async fn another_user_is_refused_until_the_slot_is_released() {
        let slots = ViewerSlots::default();
        let guard = slots
            .claim(key(), owner(ALICE, 1), CancellationToken::new())
            .await
            .unwrap();
        assert!(guard.taken_over().is_none());
        assert_eq!(slots.owner(&key()), Some(owner(ALICE, 1)));

        let refused = slots
            .claim(key(), owner(BOB, 2), CancellationToken::new())
            .await;
        assert_eq!(refused.err(), Some(Busy));

        drop(guard);
        assert_eq!(slots.owner(&key()), None);
        slots
            .claim(key(), owner(BOB, 2), CancellationToken::new())
            .await
            .unwrap();
    }

    /// Another target is its own slot.
    #[tokio::test]
    async fn slots_are_per_target() {
        let slots = ViewerSlots::default();
        let _first = slots
            .claim(key(), owner(ALICE, 1), CancellationToken::new())
            .await
            .unwrap();
        slots
            .claim(
                TargetId(Uuid::from_u128(11)),
                owner(BOB, 2),
                CancellationToken::new(),
            )
            .await
            .unwrap();
    }

    /// The same user's claim cancels the old socket and returns only after
    /// the old socket's guard has dropped; the slot is then the new owner's.
    #[tokio::test]
    async fn same_user_takeover_cancels_the_old_socket_and_waits_for_it() {
        let slots = ViewerSlots::default();
        let old_cancel = CancellationToken::new();
        let old = slots
            .claim(key(), owner(ALICE, 1), old_cancel.clone())
            .await
            .unwrap();
        release_on_cancel(old_cancel.clone(), old, Duration::from_millis(100));

        let started = Instant::now();
        let new = slots
            .claim(key(), owner(ALICE, 2), CancellationToken::new())
            .await
            .unwrap();

        assert!(old_cancel.is_cancelled());
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert_eq!(new.taken_over(), Some(&owner(ALICE, 1)));
        assert_eq!(slots.owner(&key()), Some(owner(ALICE, 2)));
    }

    /// An old socket that does not let go in time is not replaced: the new
    /// claim is refused and the old owner keeps the slot.
    #[tokio::test]
    async fn takeover_is_refused_when_the_old_socket_does_not_release() {
        let slots = ViewerSlots::default();
        let old_cancel = CancellationToken::new();
        let _old = slots
            .claim(key(), owner(ALICE, 1), old_cancel.clone())
            .await
            .unwrap();

        let refused = slots
            .claim_within(
                key(),
                owner(ALICE, 2),
                CancellationToken::new(),
                Duration::from_millis(100),
            )
            .await;

        assert_eq!(refused.err(), Some(Busy));
        assert!(old_cancel.is_cancelled());
        assert_eq!(slots.owner(&key()), Some(owner(ALICE, 1)));
    }

    /// A different user never takes over and never cancels the holder.
    #[tokio::test]
    async fn a_different_user_never_takes_over() {
        let slots = ViewerSlots::default();
        let alice_cancel = CancellationToken::new();
        let _alice = slots
            .claim(key(), owner(ALICE, 1), alice_cancel.clone())
            .await
            .unwrap();

        let refused = slots
            .claim_within(
                key(),
                owner(BOB, 2),
                CancellationToken::new(),
                Duration::from_millis(100),
            )
            .await;

        assert_eq!(refused.err(), Some(Busy));
        assert!(!alice_cancel.is_cancelled());
        assert_eq!(slots.owner(&key()), Some(owner(ALICE, 1)));
    }

    /// A refusal is due once per window per user and target, and again after.
    #[test]
    fn refusals_are_logged_once_per_window() {
        let slots = ViewerSlots::default();
        let t0 = std::time::Instant::now();
        let step = Duration::from_secs;
        assert!(slots.refusal_due_at(BOB, DESKTOP, t0));
        assert!(!slots.refusal_due_at(BOB, DESKTOP, t0 + step(1)));
        assert!(!slots.refusal_due_at(BOB, DESKTOP, t0 + step(59)));
        // Another user, or another target, has its own window.
        assert!(slots.refusal_due_at(ALICE, DESKTOP, t0 + step(1)));
        assert!(slots.refusal_due_at(BOB, TargetId(Uuid::from_u128(11)), t0 + step(1)));
        // The window is from the logged one, not the last refusal.
        assert!(slots.refusal_due_at(BOB, DESKTOP, t0 + step(61)));
        assert!(!slots.refusal_due_at(BOB, DESKTOP, t0 + step(62)));
    }

    /// An old guard dropped after its successor claimed the slot leaves the
    /// successor's slot alone.
    #[tokio::test]
    async fn a_late_old_drop_keeps_the_new_owners_slot() {
        let slots = ViewerSlots::default();
        let old = slots
            .claim(key(), owner(ALICE, 1), CancellationToken::new())
            .await
            .unwrap();
        // Take the slot out from under the old guard, as a claim that found
        // it gone would.
        slots.inner.slots.lock().unwrap().remove(&key());
        let new = slots
            .claim(key(), owner(ALICE, 2), CancellationToken::new())
            .await
            .unwrap();

        drop(old);
        assert_eq!(slots.owner(&key()), Some(owner(ALICE, 2)));

        drop(new);
        assert_eq!(slots.owner(&key()), None);
    }

    /// A ticket session (may_take_over false) gets a free slot but never takes
    /// one over, even from its own user.
    #[tokio::test]
    async fn a_ticket_claims_only_a_free_slot() {
        let slots = ViewerSlots::default();
        let ticket = ViewerOwner {
            may_take_over: false,
            ..owner(ALICE, 3)
        };
        let held = slots
            .claim_within(
                key(),
                owner(ALICE, 1),
                CancellationToken::new(),
                Duration::from_millis(50),
            )
            .await
            .ok();
        assert!(held.is_some());
        assert!(
            slots
                .claim_within(
                    key(),
                    ticket.clone(),
                    CancellationToken::new(),
                    Duration::from_millis(50)
                )
                .await
                .is_err()
        );
        drop(held);
        assert!(
            slots
                .claim_within(
                    key(),
                    ticket,
                    CancellationToken::new(),
                    Duration::from_millis(50)
                )
                .await
                .is_ok()
        );
    }
}
