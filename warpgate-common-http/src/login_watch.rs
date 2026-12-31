use poem::Request;
use poem::http::StatusCode;
use poem::session::Session;
use warpgate_common::{UserId, UserSessionId};
use warpgate_core::{SessionCloses, user_sessions};
use warpgate_db_entities::HttpSession;

use crate::auth::AuthenticatedRequestContext;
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
        let closes = ctx.services().state.lock().await.watch_closes();
        let browser_session = ctx
            .auth
            .is_session()
            .then(|| req.data::<Session>()?.get(HttpSession::SESSION_ID_DATA_KEY))
            .flatten();
        if let Some(id) = browser_session
            && !user_sessions::is_open(&ctx.services().db, id).await?
        {
            // Maybe closed before the watch began, which then does not show it.
            return Err(poem::Error::from_status(StatusCode::GONE));
        }
        Ok(Self {
            closes,
            browser_session,
            user_id: ctx.auth.as_full_user().map(|user| user.user_id()),
            keepalive: req.data::<SessionKeepalive>().map(SessionKeepalive::guard),
        })
    }

    /// Resolves when the browser session ends: when it is closed, or a fixed time after
    /// its sign-in.
    pub async fn ended(&mut self) {
        let ends_at = self
            .keepalive
            .as_ref()
            .and_then(SessionKeepaliveGuard::ends_at);
        let closed = async {
            match self.browser_session {
                Some(id) => self.closes.closed(&[id], self.user_id).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = closed => {}
            () = session_ended_at(ends_at) => {}
        }
    }
}
