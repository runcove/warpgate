//! Session closes owed after a change that cannot be undone (a deleted ticket,
//! target or user) has committed, and their retry.
//!
//! Such a change commits before the sessions it admitted are closed. If that
//! close fails, nothing can find the sessions again by what admitted them (the
//! row is gone), so the close is kept here and retried by the ticket expiry
//! sweep. The change also records the close in the database in its own
//! transaction ([`PendingSessionClose`], [`PendingUserClose`]), so a node that
//! stops before the close succeeds leaves it for the next sweep of any node.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures::StreamExt;
use rand::seq::SliceRandom;
use time::OffsetDateTime;
use tracing::{info, warn};
use warpgate_common::{UserId, UserSessionId, WarpgateError};
use warpgate_db_entities::{PendingSessionClose, PendingUserClose};

use crate::services::{TICKET_EXPIRY_SWEEP_INTERVAL, sessions_busy};
use crate::{Services, SessionsFilter};

/// Queue size past which a warning is logged. Nothing is ever dropped: the
/// queue is a set of session ids, so it cannot outgrow the real sessions.
const PENDING_CLOSES_WARN_AT: usize = 10_000;

/// Closes run side by side in a retry. Each may hold a database connection.
const CLOSES_AT_ONCE: usize = 8;

/// Sessions closed per attempt in a retry.
const CLOSE_RETRY_CHUNK: usize = 100;

/// Example ids named in a retry summary line.
const CLOSE_RETRY_EXAMPLES: usize = 3;

/// Longest first error, in characters, named in a retry summary line.
const CLOSE_RETRY_ERROR_CHARS: usize = 200;

/// What one sweep of the close retry queue did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CloseRetryOutcome {
    /// Ids taken from the queue for this sweep.
    pub retried: usize,
    /// Ids whose close failed again and went back into the queue.
    pub failed_count: usize,
    /// Ids waiting in the queue once the sweep ended (the queue length, which
    /// also counts anything queued meanwhile).
    pub queued: usize,
    /// A few of the failing ids, at most [`CLOSE_RETRY_EXAMPLES`].
    pub examples: Vec<UserSessionId>,
    /// The first error seen in the sweep.
    pub first_error: Option<String>,
}

impl CloseRetryOutcome {
    fn record_failure(&mut self, id: UserSessionId, error: &WarpgateError) {
        self.failed_count += 1;
        if self.examples.len() < CLOSE_RETRY_EXAMPLES {
            self.examples.push(id);
        }
        if self.first_error.is_none() {
            self.first_error = Some(error.to_string());
        }
    }

    /// The single log line for the sweep: its size does not grow with the
    /// number of failing ids or the length of the error.
    pub fn summary(&self) -> String {
        let closed = self.retried.saturating_sub(self.failed_count);
        let mut line = format!(
            "Close retry: {} retried, {} closed, {} failed, {} still queued",
            self.retried, closed, self.failed_count, self.queued
        );
        if !self.examples.is_empty() {
            let ids: Vec<String> = self.examples.iter().map(|id| id.0.to_string()).collect();
            let _ = write!(line, " (e.g. {})", ids.join(", "));
        }
        if let Some(error) = &self.first_error {
            let error = error.replace(['\n', '\r'], " ");
            let mut shown: String = error.chars().take(CLOSE_RETRY_ERROR_CHARS).collect();
            if error.chars().count() > CLOSE_RETRY_ERROR_CHARS {
                shown.push_str("...");
            }
            let _ = write!(line, "; first error: {shown}");
        }
        line
    }
}

/// Sessions whose close failed after the change that ended their admission
/// had committed, retried by the ticket expiry sweep. Ids are deduplicated
/// and never dropped.
#[derive(Clone, Default)]
pub struct PendingCloses {
    ids: Arc<Mutex<BTreeSet<UserSessionId>>>,
}

impl PendingCloses {
    /// A panic elsewhere must not drop closes: a poisoned lock is used as is.
    fn lock(&self) -> MutexGuard<'_, BTreeSet<UserSessionId>> {
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues sessions whose close failed. Ids already queued collapse. An
    /// id is never dropped: a revoked session left open is the fault this
    /// queue exists to prevent.
    pub(crate) fn push(&self, ids: impl IntoIterator<Item = UserSessionId>) {
        let mut queue = self.lock();
        queue.extend(ids);
        if queue.len() > PENDING_CLOSES_WARN_AT {
            warn!(
                queued = queue.len(),
                "Many sessions are waiting for a close retry"
            );
        }
    }

    fn take(&self) -> BTreeSet<UserSessionId> {
        std::mem::take(&mut *self.lock())
    }

    /// Sessions waiting for a close to be retried.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Closes taken from the queue and not yet tried. Dropped with some left (the
/// sweep's time limit cut the retry off), it puts them back.
struct Untried<'a> {
    queue: &'a PendingCloses,
    ids: BTreeSet<UserSessionId>,
}

impl Drop for Untried<'_> {
    fn drop(&mut self) {
        if !self.ids.is_empty() {
            self.queue.push(std::mem::take(&mut self.ids));
        }
    }
}

impl Services {
    /// Retries every owed close: the sessions queued in memory or recorded in
    /// the database, and the users recorded in the database. The ticket
    /// expiry sweep runs the two one by one, each with a time limit.
    pub async fn retry_pending_closes(&self) {
        self.retry_pending_session_closes().await;
        self.retry_pending_user_closes().await;
    }

    /// Retries queued session closes in chunks, side by side. The ids of a
    /// chunk that fails are retried one by one, side by side too, so one bad id
    /// does not hold back the rest; only the ids that still fail, or whose
    /// session is too busy to close, are queued again. A session already ended
    /// is a no-op for the close (it only touches open sessions) and is not
    /// queued again.
    ///
    /// One summary line is logged per sweep that had anything to retry, however
    /// many ids failed. Nothing is ever dropped from the queue.
    pub(crate) async fn retry_pending_session_closes(&self) -> CloseRetryOutcome {
        let mut untried = Untried {
            queue: &self.pending_closes,
            ids: self.pending_closes.take(),
        };
        // Closes recorded in the database survive a restart, which the
        // in-memory queue does not.
        match PendingSessionClose::pending(&self.db).await {
            Ok(persisted) => untried.ids.extend(persisted),
            Err(error) => {
                warn!(%error, "Could not read the sessions waiting to be closed; retrying the queued ones only");
            }
        }
        let ids: Vec<UserSessionId> = untried.ids.iter().copied().collect();
        let mut outcome = CloseRetryOutcome {
            retried: ids.len(),
            ..Default::default()
        };
        let owned_chunks: Vec<_> = ids.chunks(CLOSE_RETRY_CHUNK).map(<[_]>::to_vec).collect();
        let mut one_by_one: Vec<UserSessionId> = vec![];
        let mut chunks = futures::stream::iter(owned_chunks)
            .map(|chunk| async move {
                let closed = self.retry_session_closes(&chunk).await;
                (chunk, closed)
            })
            .buffer_unordered(CLOSES_AT_ONCE);
        while let Some((chunk, closed)) = chunks.next().await {
            match closed {
                Ok(busy) => self.settle_retried(&chunk, &busy, &mut untried, &mut outcome),
                Err(_) => one_by_one.extend(chunk),
            }
        }
        let mut singles = futures::stream::iter(one_by_one)
            .map(|id| async move { (id, self.retry_session_closes(&[id]).await) })
            .buffer_unordered(CLOSES_AT_ONCE);
        while let Some((id, closed)) = singles.next().await {
            match closed {
                Ok(busy) => self.settle_retried(&[id], &busy, &mut untried, &mut outcome),
                Err(error) => {
                    outcome.record_failure(id, &error);
                    self.pending_closes.push([id]);
                    untried.ids.remove(&id);
                }
            }
        }
        outcome.queued = self.pending_closes.len();
        if outcome.retried > 0 {
            if outcome.failed_count > 0 {
                warn!("{}", outcome.summary());
            } else {
                info!("{}", outcome.summary());
            }
        }
        outcome
    }

    /// Closes these sessions and forgets the record of those closed. Returns
    /// the ones that were too busy, whose record stays.
    async fn retry_session_closes(
        &self,
        ids: &[UserSessionId],
    ) -> Result<Vec<UserSessionId>, WarpgateError> {
        let busy = self
            .close_sessions_not_busy(&SessionsFilter::Sessions { ids: ids.to_vec() })
            .await?;
        let closed: Vec<UserSessionId> = ids
            .iter()
            .copied()
            .filter(|id| !busy.contains(id))
            .collect();
        self.forget_persisted_closes(&closed).await;
        Ok(busy)
    }

    /// Notes the retried `ids` as done, except the `busy` ones, which are
    /// queued again.
    fn settle_retried(
        &self,
        ids: &[UserSessionId],
        busy: &[UserSessionId],
        untried: &mut Untried<'_>,
        outcome: &mut CloseRetryOutcome,
    ) {
        for id in busy {
            outcome.record_failure(*id, &sessions_busy(1));
        }
        self.pending_closes.push(busy.iter().copied());
        for id in ids {
            untried.ids.remove(id);
        }
    }

    /// Closes every open session of each user recorded in the database. A user
    /// whose close fails keeps the row, so the next sweep retries it. The users are
    /// taken side by side, so that a slow one does not hold up the others.
    ///
    /// A recorded row is removed only if it was written no later than one
    /// sweep interval before this sweep read the table: a newer record of the
    /// same user is kept, and so is one a session still opening (its user not
    /// yet set) could have escaped, which the next sweep closes again.
    pub(crate) async fn retry_pending_user_closes(&self) {
        let read_at = OffsetDateTime::now_utc();
        let mut users = match PendingUserClose::pending(&self.db).await {
            Ok(users) => users,
            Err(error) => {
                warn!(%error, "Could not read the users waiting to have their sessions closed; retrying on the next sweep");
                return;
            }
        };
        // In a new order each time, so that a sweep cut off by its time limit
        // does not leave the same users to the end every time.
        users.shuffle(&mut rand::rng());
        let clear_up_to = read_at - TICKET_EXPIRY_SWEEP_INTERVAL;
        futures::stream::iter(users)
            .for_each_concurrent(CLOSES_AT_ONCE, |user_id| async move {
                match self.close_sessions(SessionsFilter::User { user_id }).await {
                    Ok(()) => {
                        if let Err(error) =
                            PendingUserClose::clear(&self.db, user_id, clear_up_to).await
                        {
                            warn!(%error, %user_id, "Could not clear the record of a closed user's sessions");
                        }
                    }
                    Err(error) => {
                        warn!(%error, %user_id, "Could not close a user's sessions; retrying on the next sweep");
                    }
                }
            })
            .await;
    }

    /// Removes the database record of closes owed once the sessions are
    /// closed. A failure is only logged: the record stays, and the next sweep
    /// closes the (already ended) session again, which is a no-op.
    pub(crate) async fn forget_persisted_closes(&self, ids: &[UserSessionId]) {
        if let Err(error) = PendingSessionClose::clear(&self.db, ids).await {
            warn!(%error, sessions = ids.len(), "Could not clear the record of closed sessions");
        }
    }

    /// Settles the close of all of a user's open sessions that follows a
    /// committed edit or delete. The change's own transaction wrote the user's
    /// pending-close row ([`PendingUserClose::mark`], which returned `queued`),
    /// so the row exists exactly when the change committed and a restart cannot
    /// lose the close.
    ///
    /// A close that succeeded removes the row, unless a later change wrote it
    /// again (`queued` is then older than the row, so the row stays for that
    /// change's own close). A close that failed, or that some live sessions
    /// were too busy for, leaves the row for the expiry sweep. Nothing is
    /// queued in memory: the row is the one record.
    ///
    /// `closed` is what [`Self::close_sessions_not_busy`] returned.
    pub async fn settle_user_session_close(
        &self,
        user_id: UserId,
        queued: OffsetDateTime,
        closed: Result<Vec<UserSessionId>, WarpgateError>,
    ) {
        match closed {
            Ok(busy) if !busy.is_empty() => {
                warn!(sessions = busy.len(), %user_id, "Some live sessions were too busy to close after saving a change of the user; retrying on the next sweep");
            }
            Ok(_) => {
                if let Err(error) = PendingUserClose::clear(&self.db, user_id, queued).await {
                    warn!(%error, %user_id, "Could not clear the record of a closed user's sessions; the next sweep closes them again");
                }
            }
            Err(error) => {
                warn!(%error, %user_id, "Could not close the user's sessions after saving a change; retrying on the next sweep");
            }
        }
    }

    /// Whether a close of all of this user's sessions is still recorded in the
    /// database. A queue that cannot be read counts as pending, so an
    /// unreadable queue never lets a close be skipped.
    pub async fn user_close_pending(&self, user_id: UserId) -> bool {
        PendingUserClose::is_pending(&self.db, user_id)
            .await
            .unwrap_or_else(|error| {
                warn!(%error, %user_id, "Could not read the queue of users whose sessions are waiting to be closed; treating this user's close as pending");
                true
            })
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait};
    use uuid::Uuid;
    use warpgate_common::Protocol;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_db_entities::UserSession;

    use super::*;
    use crate::approvals::tests::delivery::test_services;
    use crate::{SessionHandle, State, UserSessionStateInit};

    async fn migrated_db() -> DatabaseConnection {
        warpgate_db_entities::Parameters::set_config_migration_values(
            warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        db
    }

    async fn open_user_session(db: &DatabaseConnection, username: &str) -> UserSessionId {
        let id = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(id),
            username: Set(Some(username.into())),
            user_id: Set(None),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("HTTP".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
            closed: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn ended(db: &DatabaseConnection, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_some()
    }

    async fn fail_closes_of(db: &DatabaseConnection, username: &str) {
        db.execute_unprepared(&format!(
            "CREATE TRIGGER fail_close BEFORE UPDATE ON user_sessions \
             WHEN OLD.username = '{username}' \
             BEGIN SELECT RAISE(ABORT, 'close failed'); END"
        ))
        .await
        .unwrap();
    }

    /// The same ids queued again collapse into one entry each.
    #[test]
    fn queued_closes_collapse_duplicates() {
        let pending = PendingCloses::default();
        let ids: Vec<_> = (0..3).map(|_| UserSessionId(Uuid::new_v4())).collect();
        pending.push(ids.clone());
        pending.push(ids.clone());
        pending.push([ids[0], ids[0]]);
        assert_eq!(pending.len(), 3);
    }

    /// However large the queue gets, no id is dropped.
    #[test]
    fn the_close_queue_never_drops_an_id() {
        let pending = PendingCloses::default();
        let ids: Vec<_> = (0..PENDING_CLOSES_WARN_AT + 5)
            .map(|_| UserSessionId(Uuid::new_v4()))
            .collect();
        pending.push(ids.clone());
        pending.push(ids.clone());
        assert_eq!(pending.len(), ids.len());
        let taken = pending.take();
        assert!(ids.iter().all(|id| taken.contains(id)));
    }

    /// One session whose close keeps failing does not hold back the others
    /// queued with it; only it stays queued, and an already-ended session is
    /// not queued again.
    #[tokio::test]
    async fn a_failing_close_does_not_block_the_others() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let good_a = open_user_session(&db, "good").await;
        let bad = open_user_session(&db, "bad").await;
        let good_b = open_user_session(&db, "good").await;
        let already_ended = open_user_session(&db, "good").await;
        services
            .close_sessions(SessionsFilter::Sessions {
                ids: vec![already_ended],
            })
            .await
            .unwrap();

        fail_closes_of(&db, "bad").await;
        services
            .pending_closes
            .push([good_a, bad, good_b, already_ended]);
        services.retry_pending_closes().await;

        assert!(ended(&db, good_a).await);
        assert!(ended(&db, good_b).await);
        assert!(!ended(&db, bad).await);
        assert_eq!(services.pending_closes.len(), 1);

        db.execute_unprepared("DROP TRIGGER fail_close")
            .await
            .unwrap();
        services.retry_pending_closes().await;
        assert!(ended(&db, bad).await);
        assert_eq!(services.pending_closes.len(), 0);
    }

    /// A sweep with many failing ids yields one summary, whose length does not
    /// depend on how many ids failed, and whose queue length matches the queue.
    #[test]
    fn the_retry_summary_is_one_line_however_many_ids_fail() {
        let mut outcome = CloseRetryOutcome {
            retried: 5000,
            queued: 4000,
            ..Default::default()
        };
        let error = WarpgateError::InvalidCredentialType;
        for _ in 0..4000 {
            outcome.record_failure(UserSessionId(Uuid::new_v4()), &error);
        }
        let line = outcome.summary();
        assert!(!line.contains('\n'));
        assert!(line.contains("5000 retried, 1000 closed, 4000 failed, 4000 still queued"));
        assert_eq!(outcome.examples.len(), CLOSE_RETRY_EXAMPLES);
        assert_eq!(line.matches("(e.g. ").count(), 1);
        assert!(
            line.len() < 400,
            "summary grew with the ids: {}",
            line.len()
        );
    }

    /// A long error message is cut, so the summary stays short whatever the
    /// error says.
    #[test]
    fn the_retry_summary_bounds_the_first_error() {
        let outcome = CloseRetryOutcome {
            retried: 1,
            failed_count: 1,
            queued: 1,
            first_error: Some("e\u{e9}\n".repeat(5000)),
            ..Default::default()
        };
        let line = outcome.summary();
        assert!(!line.contains('\n'));
        assert!(line.ends_with("..."));
        assert!(
            line.len() < 1000,
            "summary grew with the error: {}",
            line.len()
        );

        let short = CloseRetryOutcome {
            first_error: Some("close failed".to_string()),
            ..outcome
        };
        assert!(short.summary().ends_with("; first error: close failed"));
    }

    /// A session that is busy cannot be closed yet: the sessions of the other users are
    /// closed all the same. It is the one that comes first, both of the sessions and of
    /// the users.
    #[tokio::test]
    async fn a_slow_user_does_not_hold_up_the_closing_of_the_others() {
        struct Flag(Arc<AtomicBool>);
        impl SessionHandle for Flag {
            fn close(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let db = migrated_db().await;
        let services = test_services(&db).await;
        let mut handles = HashMap::new();
        for _ in 0..6 {
            let closed = Arc::new(AtomicBool::new(false));
            let handle = State::register_node_local_user_session(
                &services.state,
                Protocol::Ssh,
                UserSessionStateInit {
                    remote_address: None,
                    handle: Box::new(Flag(closed.clone())),
                },
            )
            .await
            .unwrap();
            let id = handle.lock().await.user_session_id();
            handles.insert(id, (handle, closed));
        }
        let live = services.state.lock().await.user_sessions.clone();
        let mut sessions = Vec::new();
        for (n, (id, state)) in live.iter().enumerate() {
            let (handle, closed) = handles.remove(id).unwrap();
            let user_id = UserId(Uuid::from_u128(n as u128));
            state.lock().await.user_info = Some(AuthStateUserInfo {
                id: user_id,
                username: format!("user-{n}"),
            });
            PendingUserClose::mark(&db, user_id).await.unwrap();
            sessions.push((handle, state, closed));
        }

        let (_, slow, slow_closed) = &sessions[0];
        let busy = slow.lock().await;
        let retry = services.retry_pending_user_closes();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), retry)
                .await
                .is_err()
        );
        assert!(!slow_closed.load(Ordering::SeqCst));
        for (n, (_, _, closed)) in sessions.iter().enumerate().skip(1) {
            assert!(closed.load(Ordering::SeqCst), "user {n} was held up");
        }

        drop(busy);
        services.retry_pending_user_closes().await;
        assert!(slow_closed.load(Ordering::SeqCst));
    }

    /// The sweep's reported queue length is the queue's own length.
    #[tokio::test]
    async fn the_retry_outcome_reports_the_queue_length() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let good = open_user_session(&db, "good").await;
        let bad_a = open_user_session(&db, "bad").await;
        let bad_b = open_user_session(&db, "bad").await;
        fail_closes_of(&db, "bad").await;
        services.pending_closes.push([good, bad_a, bad_b]);
        let outcome = services.retry_pending_session_closes().await;
        assert_eq!(outcome.retried, 3);
        assert_eq!(outcome.failed_count, 2);
        assert_eq!(outcome.queued, 2);
        assert_eq!(outcome.queued, services.pending_closes.len());
        assert!(outcome.summary().contains("2 still queued"));
        assert!(outcome.summary().contains("1 closed"));
    }
}
