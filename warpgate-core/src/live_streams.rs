//! Live proxied HTTP requests (websockets, streamed bodies) by the user and
//! target they run for, so that taking access away can end them without ending
//! the browser session that carries them: one browser session spans several
//! targets.
//!
//! Each request is registered with what admitted it ([`LiveStreamKind`]) and
//! with the host its target was bound to at that time. A re-check applies the
//! rule of each kind and ends that kind only. Whatever the kind, a request
//! also ends once its target is bound to another host.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use warpgate_common::{TargetId, TargetOptions, UserId};

/// The host a target is bound to (its HTTP `external_host`), if any. An empty
/// value counts as no binding.
pub fn host_binding(options: &TargetOptions) -> Option<String> {
    options
        .external_host()
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
}

/// What admitted a live request, and so what must still hold for it to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LiveStreamKind {
    /// The user holds a role that grants the target: a signed-in user, or a
    /// ticket auto-approved on the user's role access.
    RoleBased,
    /// The target is public. The user's roles play no part.
    Public,
    /// Any other ticket, a token or a cluster peer: only the target's host
    /// binding is re-checked. Deleting the ticket or token ends it otherwise.
    BindingOnly,
}

/// Asks a node whether it still runs a proxied request of one of these users
/// to one of these targets.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveStreamsQuery {
    pub user_ids: Vec<UserId>,
    pub target_ids: Vec<TargetId>,
}

struct LiveStream {
    user_id: UserId,
    target_id: TargetId,
    kind: LiveStreamKind,
    host_binding: Option<String>,
    cancel: CancellationToken,
}

/// This node's live proxied HTTP requests.
#[derive(Clone, Default)]
pub struct LiveStreams {
    streams: Arc<Mutex<HashMap<u64, LiveStream>>>,
    next_id: Arc<AtomicU64>,
}

/// Keeps a request registered until it is dropped.
struct Registration {
    streams: LiveStreams,
    id: u64,
    cancel: CancellationToken,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.streams.lock().remove(&self.id);
    }
}

impl LiveStreams {
    /// A panic elsewhere must not keep a revocation from ending requests: a
    /// poisoned lock is used as is.
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, LiveStream>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers a request. The returned receiver fires when `session_close`
    /// (the browser session's own close signal) does, and when
    /// [`Self::cancel`] ends this user's requests of this kind to this target.
    /// `host_binding` is the target's [`host_binding`] the request was opened
    /// against. The request stays registered until the receiver and every
    /// resubscription of it are dropped.
    pub fn watch(
        &self,
        mut session_close: broadcast::Receiver<()>,
        user_id: UserId,
        target_id: TargetId,
        kind: LiveStreamKind,
        host_binding: Option<String>,
    ) -> broadcast::Receiver<()> {
        let (tx, rx) = broadcast::channel(1);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        self.lock().insert(
            id,
            LiveStream {
                user_id,
                target_id,
                kind,
                host_binding,
                cancel: cancel.clone(),
            },
        );
        let registration = Registration {
            streams: self.clone(),
            id,
            cancel,
        };
        tokio::spawn(async move {
            tokio::select! {
                _ = session_close.recv() => {}
                () = registration.cancel.cancelled() => {}
                () = tx.closed() => return,
            }
            let _ = tx.send(());
        });
        rx
    }

    /// The distinct (user, target, kind, host binding) tuples with live
    /// requests on this node.
    pub fn in_use(&self) -> HashSet<(UserId, TargetId, LiveStreamKind, Option<String>)> {
        self.lock()
            .values()
            .map(|stream| {
                (
                    stream.user_id,
                    stream.target_id,
                    stream.kind,
                    stream.host_binding.clone(),
                )
            })
            .collect()
    }

    /// Whether a live request on this node matches `query`.
    pub fn any_matches(&self, query: &LiveStreamsQuery) -> bool {
        self.lock().values().any(|stream| {
            query.user_ids.contains(&stream.user_id) && query.target_ids.contains(&stream.target_id)
        })
    }

    /// Ends this node's live requests of `kind` by `user_id` to `target_id`;
    /// returns how many. Requests of another kind stay.
    pub fn cancel(&self, user_id: UserId, target_id: TargetId, kind: LiveStreamKind) -> usize {
        self.cancel_where(|stream| {
            stream.user_id == user_id && stream.target_id == target_id && stream.kind == kind
        })
    }

    /// As [`Self::cancel`], for the requests opened against `host_binding`
    /// only.
    pub fn cancel_bound(
        &self,
        user_id: UserId,
        target_id: TargetId,
        kind: LiveStreamKind,
        host_binding: Option<&str>,
    ) -> usize {
        self.cancel_where(|stream| {
            stream.user_id == user_id
                && stream.target_id == target_id
                && stream.kind == kind
                && stream.host_binding.as_deref() == host_binding
        })
    }

    fn cancel_where(&self, ends: impl Fn(&LiveStream) -> bool) -> usize {
        self.lock()
            .values()
            .filter(|stream| ends(stream))
            .inspect(|stream| stream.cancel.cancel())
            .count()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::LiveStreamKind::{BindingOnly, Public, RoleBased};
    use super::*;

    const ALICE: UserId = UserId(Uuid::from_u128(1));
    const LOST: TargetId = TargetId(Uuid::from_u128(10));
    const KEPT: TargetId = TargetId(Uuid::from_u128(11));

    async fn fired(rx: &mut broadcast::Receiver<()>) -> bool {
        tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_ok()
    }

    /// Cancelling one target's streams fires their close signal and leaves
    /// the user's stream to another target running.
    #[tokio::test]
    async fn cancelling_a_target_ends_only_its_streams() {
        let streams = LiveStreams::default();
        let (_session_tx, session_rx) = broadcast::channel(1);
        let mut lost = streams.watch(session_rx.resubscribe(), ALICE, LOST, RoleBased, None);
        let mut kept = streams.watch(session_rx, ALICE, KEPT, RoleBased, None);
        assert_eq!(
            streams.in_use(),
            HashSet::from([
                (ALICE, LOST, RoleBased, None),
                (ALICE, KEPT, RoleBased, None)
            ])
        );

        assert_eq!(streams.cancel(ALICE, LOST, RoleBased), 1);

        assert!(fired(&mut lost).await);
        assert!(!fired(&mut kept).await);
    }

    /// Cancelling one kind leaves the other kinds of the same user and target
    /// running, whichever is cancelled.
    #[tokio::test]
    async fn cancelling_one_kind_leaves_the_other_kinds_running() {
        for cancelled in [RoleBased, Public, BindingOnly] {
            let streams = LiveStreams::default();
            let (_session_tx, session_rx) = broadcast::channel(1);
            let mut watched = [RoleBased, Public, BindingOnly].map(|kind| {
                let rx = streams.watch(session_rx.resubscribe(), ALICE, LOST, kind, None);
                (kind, rx)
            });

            assert_eq!(streams.cancel(ALICE, LOST, cancelled), 1);

            for (kind, rx) in &mut watched {
                assert_eq!(fired(rx).await, *kind == cancelled, "{kind:?}");
            }
        }
    }

    /// Only the requests opened against the named binding end.
    #[tokio::test]
    async fn cancelling_a_binding_leaves_the_other_bindings_running() {
        let streams = LiveStreams::default();
        let (_session_tx, session_rx) = broadcast::channel(1);
        let watch = |host: Option<&str>| {
            let host = host.map(str::to_owned);
            streams.watch(session_rx.resubscribe(), ALICE, LOST, Public, host)
        };
        let (mut old, mut new, mut unbound) = (
            watch(Some("old.example")),
            watch(Some("new.example")),
            watch(None),
        );

        assert_eq!(
            streams.cancel_bound(ALICE, LOST, Public, Some("old.example")),
            1
        );

        assert!(fired(&mut old).await);
        assert!(!fired(&mut new).await);
        assert!(!fired(&mut unbound).await);
    }

    /// The browser session closing still ends the stream.
    #[tokio::test]
    async fn the_session_close_still_ends_the_stream() {
        let streams = LiveStreams::default();
        let (session_tx, session_rx) = broadcast::channel(1);
        let mut rx = streams.watch(session_rx, ALICE, KEPT, RoleBased, None);
        session_tx.send(()).unwrap();
        assert!(fired(&mut rx).await);
    }

    /// A finished request leaves the registry.
    #[tokio::test]
    async fn a_finished_request_is_deregistered() {
        let streams = LiveStreams::default();
        let (_session_tx, session_rx) = broadcast::channel(1);
        let rx = streams.watch(session_rx, ALICE, KEPT, RoleBased, None);
        assert!(!streams.in_use().is_empty());
        drop(rx);
        for _ in 0..50 {
            if streams.in_use().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the finished request stayed registered");
    }
}
