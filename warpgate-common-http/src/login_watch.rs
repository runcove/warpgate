use std::time::SystemTime;

use poem::Request;
use poem::session::Session;
use warpgate_common::{UserId, UserSessionId};
use warpgate_core::{Services, SessionCloses, user_sessions};
use warpgate_db_entities::HttpSession;

use crate::auth::AuthenticatedRequestContext;
use crate::errors::gone_error;
use crate::keepalive::{SessionKeepalive, SessionKeepaliveGuard, session_ended_at};

/// Watches the browser session that a long-lived connection was opened from, and keeps it
/// in use until dropped.
pub struct LoginWatch {
    closes: SessionCloses,
    /// None for a request with an API token.
    browser_session: Option<UserSessionId>,
    user_id: Option<UserId>,
    keepalive: Option<SessionKeepaliveGuard>,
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
        let keepalive = req.data::<SessionKeepalive>().map(SessionKeepalive::guard);
        Ok(Self::new(closes, browser_session, user_id, keepalive))
    }

    pub const fn new(
        closes: SessionCloses,
        browser_session: Option<UserSessionId>,
        user_id: Option<UserId>,
        keepalive: Option<SessionKeepaliveGuard>,
    ) -> Self {
        Self {
            closes,
            browser_session,
            user_id,
            keepalive,
        }
    }

    pub const fn browser_session(&self) -> Option<UserSessionId> {
        self.browser_session
    }

    /// When the browser session ends, a fixed time after its sign-in.
    pub fn ends_at(&self) -> Option<SystemTime> {
        self.keepalive
            .as_ref()
            .and_then(SessionKeepaliveGuard::ends_at)
    }

    /// Resolves when the browser session ends: when it is closed, or a fixed time after
    /// its sign-in.
    pub async fn ended(&mut self) {
        let ends_at = self.ends_at();
        let closed = async {
            match self.browser_session {
                Some(_) => self.closed(None).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = closed => {}
            () = session_ended_at(ends_at) => {}
        }
    }

    /// Resolves when the browser session, the session `other` or all of the user's
    /// sessions are closed.
    pub async fn closed(&mut self, other: Option<UserSessionId>) {
        let ids: Vec<_> = other.into_iter().chain(self.browser_session).collect();
        self.closes.closed(&ids, self.user_id).await;
    }
}

/// The browser session whose cookie `req` has.
pub fn browser_session_of(req: &Request) -> Option<UserSessionId> {
    req.data::<Session>()?.get(HttpSession::SESSION_ID_DATA_KEY)
}
