use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use poem::Request;
use poem::session::Session;
use sea_orm::DatabaseConnection;
use tokio::sync::Notify;
use tokio::time::{Instant, Interval};
use tracing::{info, warn};
use warpgate_common::{UserId, UserSessionId, WarpgateError};
use warpgate_core::cluster::{REAP_INTERVAL, db_task_interval};
use warpgate_core::{CloseNotice, Services, SessionCloses, user_sessions};
use warpgate_db_entities::HttpSession;

use crate::auth::AuthenticatedRequestContext;
use crate::errors::gone_error;
use crate::keepalive::{SessionKeepalive, SessionKeepaliveGuard, session_ended_at};

/// Watches the browser session that a long-lived connection was opened from. Keeps it
/// in use until dropped, unless it is [`Self::passive`].
pub struct LoginWatch {
    closes: SessionCloses,
    db: DatabaseConnection,
    /// For reading the rows of the sessions, as a node reads those of its own
    /// (`State::close_local_sessions_ended_in_db`): it may not have been told
    /// of a close.
    recheck: Interval,
    /// None for a request with an API token.
    browser_session: Option<UserSessionId>,
    user_id: Option<UserId>,
    ends_at: Option<SystemTime>,
    in_use: Option<SessionKeepaliveGuard>,
}

impl LoginWatch {
    /// Watches the browser session of `req` from now on. A 410 if it has ended already.
    pub async fn start(req: &Request, ctx: &AuthenticatedRequestContext) -> poem::Result<Self> {
        let browser_session = ctx
            .auth
            .is_session()
            .then(|| browser_session_of(req))
            .flatten();
        let user_id = ctx.auth.as_full_user().map(|user| user.user_id());
        Self::start_for(req, ctx.services(), browser_session, user_id).await
    }

    /// The same for the browser session `browser_session` of `user_id`, whatever `req` is
    /// authorized with.
    pub async fn start_for(
        req: &Request,
        services: &Services,
        browser_session: Option<UserSessionId>,
        user_id: Option<UserId>,
    ) -> poem::Result<Self> {
        let closes = services.state.lock().await.watch_closes();
        if !user_sessions::all_open(&services.db, browser_session.as_slice()).await? {
            // Maybe closed before the watch began, which then does not show it.
            return Err(gone_error());
        }
        let keepalive = req.data::<SessionKeepalive>();
        Ok(Self::new(
            closes,
            services.db.clone(),
            browser_session,
            user_id,
            keepalive,
        ))
    }

    pub fn new(
        closes: SessionCloses,
        db: DatabaseConnection,
        browser_session: Option<UserSessionId>,
        user_id: Option<UserId>,
        keepalive: Option<&SessionKeepalive>,
    ) -> Self {
        let mut recheck = db_task_interval(REAP_INTERVAL);
        // The first read is one interval from now.
        recheck.reset();
        Self {
            closes,
            db,
            recheck,
            browser_session,
            user_id,
            ends_at: keepalive.and_then(SessionKeepalive::ends_at),
            in_use: keepalive.map(SessionKeepalive::guard),
        }
    }

    /// For a connection that a page has open whether or not anyone uses it: the browser
    /// session is watched the same, and ends as if the connection was not there when
    /// nothing else has used it for `http.cookie_max_age`.
    #[must_use]
    pub fn passive(mut self) -> Self {
        self.in_use = None;
        self
    }

    /// When the browser session ends, a fixed time after its sign-in.
    pub const fn ends_at(&self) -> Option<SystemTime> {
        self.ends_at
    }

    /// Resolves when the browser session ends: when it is closed, or a fixed time after
    /// its sign-in.
    pub async fn ended(&mut self) {
        let ends_at = self.ends_at;
        let closed = async {
            match self.browser_session {
                Some(_) => self.closed(None, &AtomicBool::new(false)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = closed => {}
            () = session_ended_at(ends_at) => {}
        }
    }

    /// Resolves when the browser session, the session `other` or all of the user's
    /// sessions are closed: when this node is told of it, or has read it in the database,
    /// whichever is first. Once `other_done` is set, the row of `other` no longer counts.
    /// A watch that missed closes reads the rows at once.
    pub async fn closed(&mut self, other: Option<UserSessionId>, other_done: &AtomicBool) {
        let Self {
            closes,
            db,
            recheck,
            browser_session,
            user_id,
            ..
        } = self;
        let ids: Vec<_> = other.iter().chain(&*browser_session).copied().collect();
        let missed = Notify::new();
        let told = async {
            while closes.closed(&ids, *user_id).await == CloseNotice::Missed {
                if browser_session.is_none() && user_id.is_some() {
                    // A close of all the user's sessions is not in the row of `other`.
                    return;
                }
                missed.notify_one();
            }
        };
        let ended_in_db = async {
            loop {
                tokio::select! {
                    _ = recheck.tick() => {}
                    () = missed.notified() => {}
                }
                let ids = if other_done.load(Ordering::SeqCst) {
                    browser_session.as_slice()
                } else {
                    &ids
                };
                if !open_in_db(db, ids).await {
                    info!(sessions = ?ids, "Ending a connection of a session that has ended in the database");
                    return;
                }
            }
        };
        tokio::select! {
            biased;
            () = told => {}
            () = ended_in_db => {}
        }
    }

    /// Whether by their rows, read when this is awaited, the browser session is open and
    /// the session `other` was not closed. `other` may have ended by itself. As in
    /// [`Self::closed`], a database error ends nothing.
    pub fn is_open_in_db(
        &self,
        other: Option<UserSessionId>,
    ) -> impl Future<Output = bool> + use<> {
        let (db, browser_session) = (self.db.clone(), self.browser_session);
        async move {
            let open = open_in_db(&db, browser_session.as_slice()).await;
            let closed = match other {
                Some(id) => user_sessions::is_closed(&db, id)
                    .await
                    .unwrap_or_else(|error| {
                        log_recheck_error(&error);
                        false
                    }),
                None => false,
            };
            open && !closed
        }
    }
}

/// Whether none of the sessions `ids` has ended by their rows. A database error ends
/// nothing.
async fn open_in_db(db: &DatabaseConnection, ids: &[UserSessionId]) -> bool {
    user_sessions::all_open(db, ids)
        .await
        .unwrap_or_else(|error| {
            log_recheck_error(&error);
            true
        })
}

/// When this node last logged that it could not read the rows of sessions for a
/// [`LoginWatch`].
static RECHECK_ERROR_LOGGED: Mutex<Option<Instant>> = Mutex::new(None);

fn log_recheck_error(error: &WarpgateError) {
    if is_log_due(&RECHECK_ERROR_LOGGED) {
        warn!(%error, "Could not check the sessions of long-lived connections");
    }
}

/// Whether [`REAP_INTERVAL`] has passed since `last`, which is then set to now.
/// All watches of a node share one, so that many of them log one line.
fn is_log_due(last: &Mutex<Option<Instant>>) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last.is_none_or(|at| at.elapsed() >= REAP_INTERVAL);
    if due {
        *last = Some(Instant::now());
    }
    due
}

/// The browser session whose cookie `req` has.
pub fn browser_session_of(req: &Request) -> Option<UserSessionId> {
    req.data::<Session>()?.get(HttpSession::SESSION_ID_DATA_KEY)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Many watches that cannot read the rows log one line per interval.
    #[tokio::test(start_paused = true)]
    async fn unreadable_rows_are_logged_once_per_interval() {
        let last = Mutex::new(None);
        assert!(is_log_due(&last));
        assert!(!is_log_due(&last));
        tokio::time::advance(REAP_INTERVAL).await;
        assert!(is_log_due(&last));
        assert!(!is_log_due(&last));
    }
}
