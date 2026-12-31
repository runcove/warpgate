use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use poem::session::Session;
use poem::{FromRequest, Request};
use sea_orm::{DatabaseConnection, EntityTrait};
use tokio::sync::{Mutex, broadcast, mpsc};
use tracing::{error, info, warn};
use warpgate_common::{UserId, UserSessionId, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::get_client_socket_addr;
use warpgate_common_http::{SessionAuthorization, SessionKeepalive, SessionKeepaliveGuard};
use warpgate_core::{State, UserSessionStateInit, WarpgateServerHandle};
use warpgate_db_entities::HttpSession;

use crate::common::{PROTOCOL_NAME, SessionExt};
use crate::middleware::ticket::{TicketSessionKey, ticket_session_key};
use crate::second_press::RecentSignOuts;
use crate::session_handle::{HttpSessionHandle, SessionHandleCommand};

/// The node's view of one user session. Removing the entry fires its
/// `close_sender`, aborting the requests and websockets served through it, and
/// drops the last reference to `handle`, whose teardown detaches a
/// cookie-backed session and ends a node-owned (header-ticket) one. Anything
/// that stores a lasting clone of `handle` keeps that teardown from running.
struct SessionEntry {
    handle: Arc<Mutex<WarpgateServerHandle>>,
    close_sender: broadcast::Sender<()>,
    last_activity: Instant,
    /// Set for a [`TemporaryTicketSession`]: the key this entry is indexed
    /// under in `ticket_sessions`, so removing it clears the index too.
    ticket_key: Option<TicketSessionKey>,
}

fn is_session_expired(
    last_activity: Instant,
    keepalive: Option<&Weak<()>>,
    now: Instant,
    max_age: Duration,
) -> bool {
    now.duration_since(last_activity) > max_age
        && keepalive.is_none_or(|token| token.strong_count() == 0)
}

pub struct SessionStore {
    sessions: HashMap<UserSessionId, SessionEntry>,
    /// What the requests and connections of a browser session hold while it is
    /// in use here, see [`Self::keepalive`]. Apart from `sessions`: a request
    /// of the web UI makes no entry there. [`Self::vacuum`] removes those that
    /// nothing holds any more.
    keepalives: HashMap<UserSessionId, Weak<()>>,
    /// Lets consecutive header-ticket requests share one user session: they
    /// carry no cookie, so without this index every request would register a
    /// session (and a target session, and an audit event) of its own.
    ticket_sessions: HashMap<TicketSessionKey, UserSessionId>,
    this: Weak<Mutex<Self>>,
    /// How long a browser session lasts after its sign-in
    /// (`http.session_lifetime`): connections opened from it end then too.
    session_lifetime: Duration,
    /// The sign-outs of the last seconds, for a second press of the button
    pub sign_outs: RecentSignOuts,
}

/// A server handle vetted against the request's own authorization: minted only
/// by [`SessionStore::handle_for_request`] (or its login-path variant
/// [`SessionStore::handle_for_login`]), after the user check every branch
/// runs. Request-serving code takes this instead of a bare handle, so a new
/// code path cannot skip the check.
pub struct UserBoundHandle(Arc<Mutex<WarpgateServerHandle>>);

impl std::ops::Deref for UserBoundHandle {
    type Target = Arc<Mutex<WarpgateServerHandle>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Why the cookie's session cannot serve the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The session is attributed to a user other than the cookie's
    /// authorization (or the cookie carries none).
    OtherUser,
    /// The session is gone or ended, but the cookie still carries an
    /// authorization issued under it.
    EndedWithAuth,
}

enum Resolved {
    Handle(UserBoundHandle),
    Refused(Refusal),
}

enum Adoption {
    Adopted(Arc<Mutex<WarpgateServerHandle>>),
    /// The row is gone, ended or not a cookie-backed HTTP session.
    Gone,
    OtherUser,
}

/// The user the request's browser session is authorized as, if any.
fn request_auth_user_id(session: &Session) -> Option<UserId> {
    match session.get_auth() {
        Some(
            SessionAuthorization::User { user_id, .. }
            | SessionAuthorization::Ticket { user_id, .. },
        ) => Some(user_id),
        None => session.get_bound_auth().map(|auth| auth.user_id),
    }
}

pub const SESSION_ID_SESSION_KEY: &str = HttpSession::SESSION_ID_DATA_KEY;

impl SessionStore {
    pub fn new() -> Arc<Mutex<Self>> {
        Arc::new_cyclic(|me| {
            Mutex::new(Self {
                sessions: HashMap::new(),
                keepalives: HashMap::new(),
                ticket_sessions: HashMap::new(),
                this: me.clone(),
                session_lifetime: warpgate_common::HttpConfig::default().session_lifetime,
                sign_outs: RecentSignOuts::default(),
            })
        })
    }

    pub const fn set_session_lifetime(&mut self, lifetime: Duration) {
        self.session_lifetime = lifetime;
    }

    /// When `session` ends, a fixed time after its sign-in; `None` for one
    /// that has not signed in.
    pub fn session_end(&self, session: &Session) -> Option<std::time::SystemTime> {
        crate::session_storage::session_signed_in_at(session)
            .map(|at| crate::session_storage::session_ends_at(at, self.session_lifetime).into())
    }

    pub async fn process_request(&mut self, mut req: Request) -> poem::Result<Request> {
        let session = <&Session>::from_request_without_body(&req).await?;
        crate::session_storage::mark_session_active(session);

        if let Some(session_id) = session.get_session_id() {
            if let Some(entry) = self.sessions.get_mut(&session_id) {
                entry.last_activity = Instant::now();
            }
            let ends_at = self.session_end(session);
            req.set_data(SessionKeepalive::new(self.keepalive(session_id)).ending_at(ends_at));
        }

        Ok(req)
    }

    /// The server handle for this request's browser session: the live local
    /// one, a re-attached view over the still-open session the cookie already
    /// references (created on another node, or detached here), or a fresh
    /// registration when the cookie references none. The one refusal is a
    /// cookie referencing a session attributed to a different user — checked
    /// here for every branch, which is what the returned [`UserBoundHandle`]
    /// attests.
    pub async fn handle_for_request(
        &mut self,
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
    ) -> poem::Result<UserBoundHandle> {
        match self.resolve_handle(req, ctx).await? {
            Resolved::Handle(handle) => Ok(handle),
            Resolved::Refused(refusal) => {
                if refusal == Refusal::EndedWithAuth {
                    // The cookie names a session that is gone or ended. If it
                    // also carries an authorization, that authorization was
                    // issued under the ended session: deleting the stored
                    // browser sessions is what makes an administrative close
                    // cluster-wide, but a request already in flight when that
                    // happened writes its copy back afterwards, so a revoked
                    // cookie can outlive the close. Registering a replacement
                    // session would hand it a fresh login and undo the close,
                    // so the browser session is dropped instead and the caller
                    // has to authenticate again.
                    <&Session>::from_request_without_body(req).await?.purge();
                }
                Err(poem::Error::from_status(
                    poem::http::StatusCode::UNAUTHORIZED,
                ))
            }
        }
    }

    /// [`Self::handle_for_request`] for the login entry points (SSO start, SSO
    /// return, password and OTP submission), which are where a browser holding
    /// a stale cookie goes to get a working one.
    ///
    /// Where [`Self::handle_for_request`] refuses the cookie's session — it is
    /// attributed to a user other than the cookie's authorization, or it is
    /// gone or ended while the cookie still carries an authorization — this
    /// discards the browser session's contents and registers a fresh,
    /// unauthenticated session in its place, so the login can proceed. The
    /// refusal is an error, and an error skips the session middleware's
    /// write-back, so without this the stale cookie would come back unchanged
    /// and be refused again on every attempt.
    ///
    /// Security invariant: the refusal of an ended session's authorization is
    /// what keeps a revoked cookie from regaining it after an administrative
    /// close. The replacement carries none of the old browser session's
    /// entries — no authorization, no user session id — so the caller holds
    /// no login until it completes the IdP or password login again. The
    /// cookie's storage id is deliberately kept, so the write-back reaches the
    /// browser even from a forwarded request; the login that completes on it
    /// rotates that id, like every completed login (`authorize_session` on the
    /// first hop, `on_login_owner`'s `SessionRotation` after a
    /// forwarded step).
    ///
    /// Known limitations, all failing safe:
    /// - A password login that finds an in-progress auth state still keyed by
    ///   the stale session id (they live until the auth state store's vacuum)
    ///   reuses it and never gets here, so it still ends refused, as before,
    ///   until that state ages out.
    /// - Concurrent login entries on one stale cookie each register a
    ///   replacement and the last write-back wins; an SSO handshake bound to
    ///   a losing replacement fails at its return and has to be retried.
    /// - If the SSO return fails after replacing the session, the replacement
    ///   is not written back: the browser keeps the stale cookie, and the
    ///   unused replacement is ended by the orphan sweep.
    pub async fn handle_for_login(
        &mut self,
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
    ) -> poem::Result<UserBoundHandle> {
        let session = <&Session>::from_request_without_body(req).await?;
        if crate::common::is_target_host_session(session) {
            // A target-host session names the user session it shares with the
            // control plane and every bound host: a login started here gets a
            // fresh one, so it can neither take over nor (as another user)
            // end that shared sign-in.
            session.clear();
            return Ok(UserBoundHandle(self.create_handle_for(req, ctx).await?));
        }
        match self.resolve_handle(req, ctx).await? {
            Resolved::Handle(handle) => Ok(handle),
            Resolved::Refused(refusal) => {
                let old_session_id = session.get_session_id();
                // `clear`, not `purge`: a purged session ignores every later
                // write, so the replacement's session id would be dropped and
                // the cookie removed. A cleared one is marked changed and is
                // written back under the same cookie id — which also survives
                // a forwarded request, whose own cookie changes never reach
                // the browser — with only the replacement's entries.
                session.clear();
                let handle = self.create_handle_for(req, ctx).await?;
                let new_session_id = session.get_session_id();
                match refusal {
                    // A cookie authorized as one user naming another user's
                    // session is an inconsistency worth an operator's look.
                    Refusal::OtherUser => warn!(
                        ?refusal,
                        ?old_session_id,
                        ?new_session_id,
                        "Replacing a browser session attributed to another user at login"
                    ),
                    Refusal::EndedWithAuth => info!(
                        ?refusal,
                        ?old_session_id,
                        ?new_session_id,
                        "Replacing a stale browser session at a login entry point"
                    ),
                }
                Ok(UserBoundHandle(handle))
            }
        }
    }

    async fn resolve_handle(
        &mut self,
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
    ) -> poem::Result<Resolved> {
        let session = <&Session>::from_request_without_body(req).await?;

        // A header-borne ticket has no cookie to resolve, so it is recognised
        // by the ticket it presents instead — otherwise every request would
        // register a session of its own.
        if let Some(key) = ticket_session_key(req, session) {
            if let Some(entry) = self
                .ticket_sessions
                .get(&key)
                .copied()
                .and_then(|id| self.sessions.get_mut(&id))
            {
                entry.last_activity = Instant::now();
                return Ok(Resolved::Handle(UserBoundHandle(entry.handle.clone())));
            }
            return Ok(Resolved::Handle(UserBoundHandle(
                self.create_handle_for(req, ctx).await?,
            )));
        }

        if let Some(handle) = self.handle_for(session) {
            // An adopted view's user is stamped lazily, so an unattributed
            // handle passes; once attributed, it is handed out only to its
            // user — the live-entry equivalent of `adopt_handle_for`'s check.
            let state_user_id = handle
                .lock()
                .await
                .user_session_state()
                .lock()
                .await
                .user_info
                .as_ref()
                .map(|user| user.id);
            if state_user_id.is_some() && state_user_id != request_auth_user_id(session) {
                return Ok(Resolved::Refused(Refusal::OtherUser));
            }
            return Ok(Resolved::Handle(UserBoundHandle(handle)));
        }
        if let Some(id) = session.get_session_id() {
            match self.adopt_handle_for(req, ctx, id).await? {
                Adoption::Adopted(handle) => {
                    return Ok(Resolved::Handle(UserBoundHandle(handle)));
                }
                Adoption::OtherUser => return Ok(Resolved::Refused(Refusal::OtherUser)),
                Adoption::Gone => {}
            }
            if request_auth_user_id(session).is_some() {
                return Ok(Resolved::Refused(Refusal::EndedWithAuth));
            }
            // Unauthenticated, so there is no authority to carry over and
            // nothing to undo — the id is a leftover (its session reaped while
            // the cookie lived on) and this is someone arriving to log in.
        }
        Ok(Resolved::Handle(UserBoundHandle(
            self.create_handle_for(req, ctx).await?,
        )))
    }

    async fn create_handle_for(
        &mut self,
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
    ) -> poem::Result<Arc<Mutex<WarpgateServerHandle>>> {
        let session = <&Session>::from_request_without_body(req).await?;

        let (session_handle, session_handle_rx) = HttpSessionHandle::new();
        let init = Self::state_init_for(req, ctx, session_handle).await;
        // A header-ticket session is held open by this node's entry alone: it
        // has no stored browser session, so the orphan sweep would end it
        // while it is still serving. Its lifetime is this node's, and it
        // registers as such.
        let server_handle = if ticket_session_key(req, session).is_some() {
            State::register_node_local_user_session(&ctx.services().state, PROTOCOL_NAME, init)
                .await?
        } else {
            State::register_nonlocal_user_session(&ctx.services().state, PROTOCOL_NAME, init)
                .await?
        };

        let id = server_handle.lock().await.user_session_id();
        session.set(SESSION_ID_SESSION_KEY, id);
        self.install_entry(req, ctx, id, server_handle.clone(), session_handle_rx)?;
        Ok(server_handle)
    }

    /// A node-local handle over a still-open user session this node has no
    /// live entry for: the parent row is validated once here. `None` means the
    /// row is gone, ended or not an HTTP session — nothing to re-attach to.
    /// Per-request liveness comes from the cookie-session storage row, which a
    /// close deletes cluster-wide.
    async fn adopt_handle_for(
        &mut self,
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
        id: UserSessionId,
    ) -> poem::Result<Adoption> {
        if let Some(entry) = self.sessions.get(&id) {
            return Ok(Adoption::Adopted(entry.handle.clone()));
        }

        let session = <&Session>::from_request_without_body(req).await?;
        let Some(row) = warpgate_db_entities::UserSession::Entity::find_by_id(id)
            .one(&ctx.services().db)
            .await
            .map_err(WarpgateError::from)?
            // `node_id` must be NULL: a node-owned (ticket) session lives and
            // dies with its node and is never re-attached to from a cookie —
            // the query enforces it rather than the absence of such a cookie.
            .filter(|row| {
                row.ended.is_none()
                    && row.node_id.is_none()
                    && row.protocol == PROTOCOL_NAME.to_string()
            })
        else {
            return Ok(Adoption::Gone);
        };
        if row.user_id != request_auth_user_id(session) {
            return Ok(Adoption::OtherUser);
        }

        let (session_handle, session_handle_rx) = HttpSessionHandle::new();
        let server_handle = State::adopt_user_session(
            &ctx.services().state,
            id,
            PROTOCOL_NAME,
            Self::state_init_for(req, ctx, session_handle).await,
        )
        .await;
        self.install_entry(req, ctx, id, server_handle.clone(), session_handle_rx)?;
        Ok(Adoption::Adopted(server_handle))
    }

    async fn state_init_for(
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
        session_handle: HttpSessionHandle,
    ) -> UserSessionStateInit {
        UserSessionStateInit {
            remote_address: get_client_socket_addr(req, ctx.services()).await,
            handle: Box::new(session_handle),
        }
    }

    fn install_entry(
        &mut self,
        req: &Request,
        ctx: &UnauthenticatedRequestContext,
        id: UserSessionId,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        session_handle_rx: mpsc::UnboundedReceiver<SessionHandleCommand>,
    ) -> poem::Result<()> {
        let ticket_key = req
            .extensions()
            .get::<Session>()
            .and_then(|session| ticket_session_key(req, session));

        let (session_close_sender, _) = broadcast::channel(1);
        self.sessions.insert(
            id,
            SessionEntry {
                handle: server_handle,
                close_sender: session_close_sender,
                last_activity: Instant::now(),
                ticket_key,
            },
        );
        if let Some(key) = ticket_key {
            self.ticket_sessions.insert(key, id);
        }

        let Some(this) = self.this.upgrade() else {
            return Err(anyhow::anyhow!("Invalid session state").into());
        };
        Self::spawn_close_listener(this, ctx.services().db.clone(), id, session_handle_rx);
        Ok(())
    }

    fn spawn_close_listener(
        this: Arc<Mutex<Self>>,
        db: DatabaseConnection,
        id: UserSessionId,
        mut session_handle_rx: mpsc::UnboundedReceiver<SessionHandleCommand>,
    ) {
        tokio::spawn(async move {
            while let Some(command) = session_handle_rx.recv().await {
                match command {
                    SessionHandleCommand::Close => {
                        // A cluster-wide logout, not just a local detach: the
                        // stored browser sessions are what keep the login
                        // valid on every node.
                        if let Err(error) = warpgate_core::user_sessions::revoke(&db, id).await {
                            error!(%id, %error, "Could not revoke the closed HTTP session");
                        }
                        info!(%id, "Removed HTTP session");
                        this.lock().await.remove_session_by_id(id);
                    }
                }
            }
        });
    }

    pub fn handle_for(&self, session: &Session) -> Option<Arc<Mutex<WarpgateServerHandle>>> {
        session
            .get_session_id()
            .and_then(|id| self.sessions.get(&id))
            .map(|entry| entry.handle.clone())
    }

    /// The login's close signal: fires when the session is removed from this
    /// node — an admin close, a logout, or expiry — aborting whatever is
    /// served through it. `None` only for a session this node holds no entry
    /// for.
    pub fn close_receiver_by_id(&self, id: UserSessionId) -> Option<broadcast::Receiver<()>> {
        self.sessions
            .get(&id)
            .map(|entry| entry.close_sender.subscribe())
    }

    /// Get a token that prevents the session from getting cleaned up
    /// until it's dropped: its entry here, if it has one now or gets one
    /// later, and its stored browser sessions ([`Self::live_session_ids`]).
    /// All who hold one for the same session share it.
    fn keepalive(&mut self, id: UserSessionId) -> Arc<()> {
        let held = self.keepalives.entry(id).or_default();
        held.upgrade().unwrap_or_else(|| {
            let token = Arc::new(());
            *held = Arc::downgrade(&token);
            token
        })
    }

    /// [`Self::keepalive`] as a guard a proxied request can hold for as long as
    /// it runs, for sessions whose requests carry no keepalive of their own.
    pub(crate) fn keepalive_guard(
        &mut self,
        id: UserSessionId,
        ends_at: Option<std::time::SystemTime>,
    ) -> SessionKeepaliveGuard {
        SessionKeepalive::new(self.keepalive(id))
            .ending_at(ends_at)
            .guard()
    }

    pub fn remove_session(&mut self, session: &Session) {
        if let Some(id) = session.get_session_id() {
            self.remove_session_by_id(id);
        }
    }

    /// Expires idle local entries. Removing an entry drops the last handle
    /// reference, and what that does is the session's own business: a
    /// connection-bound session (a header ticket's) ends, while a cookie-backed
    /// one is only detached, since another node may still be serving it and
    /// shared storage GC is the authority for global idle expiration.
    pub fn vacuum(&mut self, session_max_age: Duration) {
        self.keepalives.retain(|_, token| token.strong_count() > 0);
        let now = Instant::now();
        let to_remove: Vec<UserSessionId> = self
            .sessions
            .iter()
            .filter(|(id, entry)| {
                // A handle a request still holds is in use even if the entry
                // looks idle: a header-ticket request registers no keepalive,
                // since the token is attached before its session exists.
                Arc::strong_count(&entry.handle) == 1
                    && is_session_expired(
                        entry.last_activity,
                        self.keepalives.get(id),
                        now,
                        session_max_age,
                    )
            })
            .map(|(id, _)| *id)
            .collect();
        for id in to_remove {
            info!(%id, "Expiring idle local HTTP session handle");
            self.remove_session_by_id(id);
        }
    }

    /// The sessions this node is actively serving, so their stored browser
    /// sessions can be kept from ageing out under a long-lived connection.
    pub fn live_session_ids(&self) -> Vec<UserSessionId> {
        let in_use = self
            .keepalives
            .iter()
            .filter(|(_, token)| token.strong_count() > 0)
            .map(|(id, _)| *id);
        let served = self
            .sessions
            .iter()
            .filter(|(_, entry)| Arc::strong_count(&entry.handle) > 1)
            .map(|(id, _)| *id);
        let live: HashSet<_> = in_use.chain(served).collect();
        live.into_iter().collect()
    }

    /// Detaches the parent's local handle. Its target sessions are owned by
    /// the parent state and drop with it, which is what aborts the requests
    /// served through them.
    fn remove_session_by_id(&mut self, id: UserSessionId) {
        if let Some(entry) = self.sessions.remove(&id) {
            // Only if it still points here: the key may already have been
            // re-registered by a later request.
            if let Some(key) = entry.ticket_key
                && self.ticket_sessions.get(&key) == Some(&id)
            {
                self.ticket_sessions.remove(&key);
            }
            let _ = entry.close_sender.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_session_expires() {
        let now = Instant::now();
        let stale = now - Duration::from_secs(60);
        assert!(is_session_expired(stale, None, now, Duration::from_secs(1)));
        assert!(!is_session_expired(
            now,
            Some(&Weak::new()),
            now,
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn live_connection_spares_session() {
        let now = Instant::now();
        let stale = now - Duration::from_secs(60);

        let token = Arc::new(());
        let keepalive = Arc::downgrade(&token);
        assert!(!is_session_expired(
            stale,
            Some(&keepalive),
            now,
            Duration::from_secs(1)
        ));

        drop(token);
        assert!(is_session_expired(
            stale,
            Some(&keepalive),
            now,
            Duration::from_secs(1)
        ));
    }

    #[poem::handler]
    async fn register(
        req: &Request,
        store: poem::web::Data<&Arc<Mutex<SessionStore>>>,
        ctx: poem::web::Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<()> {
        store.lock().await.handle_for_request(req, ctx.0).await?;
        Ok(())
    }

    /// Registers one throwaway session (a request with no cookie has no
    /// keepalive of its own, as for a public or ticket request), backdated
    /// past `max_age`.
    async fn idle_throwaway_session(
        store: &Arc<Mutex<SessionStore>>,
        max_age: Duration,
    ) -> (UserSessionId, broadcast::Receiver<()>) {
        use poem::session::{CookieConfig, MemoryStorage, ServerSession};
        use poem::{EndpointExt, Route, get};

        let ctx = UnauthenticatedRequestContext::new(
            crate::test_db::services(crate::test_db::memory_db().await).await,
        )
        .await;
        let app = Route::new()
            .at("/", get(register))
            .data(store.clone())
            .data(ctx)
            .with(ServerSession::new(
                CookieConfig::default(),
                MemoryStorage::new(),
            ));
        poem::test::TestClient::new(app)
            .get("/")
            .send()
            .await
            .assert_status_is_ok();

        let mut guard = store.lock().await;
        let id = *guard.sessions.keys().next().unwrap();
        let close_rx = guard.close_receiver_by_id(id).unwrap();
        guard.sessions.get_mut(&id).unwrap().last_activity =
            Instant::now() - max_age - Duration::from_secs(1);
        (id, close_rx)
    }

    #[tokio::test]
    async fn vacuum_spares_an_idle_session_while_a_keepalive_is_held() {
        let max_age = Duration::from_secs(60);
        let store = SessionStore::new();
        let (id, mut close_rx) = idle_throwaway_session(&store, max_age).await;

        let mut guard = store.lock().await;
        let _keepalive = guard.keepalive_guard(id, None);
        guard.vacuum(max_age);

        assert!(guard.sessions.contains_key(&id));
        assert!(matches!(
            close_rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn vacuum_removes_an_idle_session_once_the_keepalive_drops() {
        let max_age = Duration::from_secs(60);
        let store = SessionStore::new();
        let (id, mut close_rx) = idle_throwaway_session(&store, max_age).await;

        let mut guard = store.lock().await;
        drop(guard.keepalive_guard(id, None));
        guard.vacuum(max_age);

        assert!(!guard.sessions.contains_key(&id));
        assert!(close_rx.try_recv().is_ok());
    }

    /// A web UI request makes no entry for its session, and a node that was
    /// restarted has none. The session is in use until the last guard goes.
    #[tokio::test]
    async fn a_session_without_an_entry_is_live_while_a_guard_is_held() {
        let store = SessionStore::new();
        let mut store = store.lock().await;
        let id = UserSessionId(uuid::Uuid::new_v4());

        let first = store.keepalive_guard(id, None);
        let second = store.keepalive_guard(id, None);
        for guard in [first, second] {
            store.vacuum(Duration::ZERO);
            assert_eq!(store.live_session_ids(), [id]);
            drop(guard);
        }
        assert!(store.live_session_ids().is_empty());
        store.vacuum(Duration::ZERO);
        assert!(store.keepalives.is_empty());
    }

    /// The guard was there first, and the entry comes with a later request.
    #[tokio::test]
    async fn a_guard_also_holds_an_entry_made_later() {
        let max_age = Duration::from_secs(60);
        let store = SessionStore::new();
        let (id, _close_rx) = idle_throwaway_session(&store, max_age).await;

        let mut store = store.lock().await;
        let entry = store.sessions.remove(&id).unwrap();
        let guard = store.keepalive_guard(id, None);
        store.sessions.insert(id, entry);
        store.vacuum(max_age);
        assert!(store.sessions.contains_key(&id));
        assert_eq!(store.live_session_ids(), [id]);

        drop(guard);
        store.vacuum(max_age);
        assert!(store.sessions.is_empty());
        assert!(store.live_session_ids().is_empty());
    }
}

#[cfg(test)]
mod stale_cookie_login_tests {
    //! A browser whose cookie names a session the store refuses — attributed
    //! to another user, or gone while the cookie still carries a login — gets
    //! a fresh, unauthenticated session at a login entry point, and keeps it:
    //! the refusal is an error, which the session middleware does not write
    //! back, so unless the login path replaces the session itself the same
    //! cookie is refused on every attempt. Anywhere else the refusal stands.
    use poem::session::{CookieConfig, MemoryStorage, ServerSession, SessionStorage};
    use poem::test::{TestClient, TestResponse};
    use poem::web::Data;
    use poem::{Endpoint, EndpointExt, Route, get, handler};
    use sea_orm::sea_query::Expr;
    use sea_orm::{ActiveModelTrait, ColumnTrait, QueryFilter, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_core::Services;
    use warpgate_db_entities::UserSession;

    use super::*;
    use crate::session_storage::SharedSessionStorage;

    const ALICE: UserId = UserId(Uuid::from_u128(1));
    const BOB: UserId = UserId(Uuid::from_u128(2));

    async fn services() -> Services {
        let db = crate::test_db::memory_db().await;
        crate::test_db::insert_user(&db, ALICE, "alice").await;
        crate::test_db::insert_user(&db, BOB, "bob").await;
        crate::test_db::services(db).await
    }

    type Store = Arc<Mutex<SessionStore>>;

    /// What the resolved session looks like: its user session id and the
    /// login the browser session carries.
    fn describe(id: UserSessionId, session: &Session) -> String {
        let user = match session.get_auth() {
            Some(SessionAuthorization::User { username, .. }) => username,
            Some(SessionAuthorization::Ticket { username, .. }) => format!("ticket:{username}"),
            None => "nobody".into(),
        };
        format!("{id} {user}")
    }

    /// A login entry point: resolves the session the way SSO start, SSO
    /// return and password/OTP submission do.
    #[handler]
    async fn login_entry(
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let id = crate::common::session_id_for_login(req, ctx.0)
            .await
            .map_err(poem::Error::from)?;
        Ok(describe(id, session))
    }

    /// Any other caller of the store, such as the catchall.
    #[handler]
    async fn other_entry(
        req: &Request,
        session: &Session,
        store: Data<&Store>,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let handle = store.lock().await.handle_for_request(req, ctx.0).await?;
        let id = handle.lock().await.user_session_id();
        Ok(describe(id, session))
    }

    /// Case (1): a live session attributed to alice, behind a cookie that is
    /// logged in as bob.
    #[handler]
    async fn seed_other_user(
        req: &Request,
        session: &Session,
        store: Data<&Store>,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let handle = store.lock().await.handle_for_request(req, ctx.0).await?;
        handle
            .lock()
            .await
            .set_user_info(AuthStateUserInfo {
                id: ALICE,
                username: "alice".into(),
            })
            .await?;
        session.set_auth(SessionAuthorization::User {
            user_id: BOB,
            username: "bob".into(),
        });
        let id = handle.lock().await.user_session_id();
        Ok(describe(id, session))
    }

    /// Case (2): a cookie logged in as alice that names a user session that
    /// no longer exists (closed and reaped, or never on this cluster).
    #[handler]
    fn seed_gone_with_auth(session: &Session) -> String {
        let gone = UserSessionId(Uuid::new_v4());
        session.set(SESSION_ID_SESSION_KEY, gone);
        session.set_auth(SessionAuthorization::User {
            user_id: ALICE,
            username: "alice".into(),
        });
        describe(gone, session)
    }

    /// Case (2) as an administrative close leaves it: alice's session, ended
    /// in the database and dropped from this node, behind her logged-in
    /// cookie.
    #[handler]
    async fn seed_ended_with_auth(
        req: &Request,
        session: &Session,
        store: Data<&Store>,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let mut store = store.lock().await;
        let handle = store.handle_for_request(req, ctx.0).await?;
        let alice = AuthStateUserInfo {
            id: ALICE,
            username: "alice".into(),
        };
        handle.lock().await.set_user_info(alice).await?;
        session.set_auth(SessionAuthorization::User {
            user_id: ALICE,
            username: "alice".into(),
        });
        let id = handle.lock().await.user_session_id();
        drop(handle);
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::Ended,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(UserSession::Column::Id.eq(id))
            .exec(&ctx.services().db)
            .await
            .map_err(WarpgateError::from)?;
        store.remove_session_by_id(id);
        Ok(describe(id, session))
    }

    /// A target-host session of alice's: bound auth only, naming her live
    /// user session, under which her control-plane sign-in also keeps an
    /// auth state.
    #[handler]
    async fn seed_bound(
        req: &Request,
        session: &Session,
        store: Data<&Store>,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let handle = store.lock().await.handle_for_request(req, ctx.0).await?;
        let alice = AuthStateUserInfo {
            id: ALICE,
            username: "alice".into(),
        };
        handle.lock().await.set_user_info(alice).await?;
        let id = handle.lock().await.user_session_id();
        // The control plane's own browser session, which backs the shared
        // user session as it does in production.
        HttpSession::ActiveModel {
            id: Set(format!("control-plane-{id}")),
            expires: Set(None),
            data: Set("{}".to_owned()),
            updated: Set(OffsetDateTime::now_utc()),
            user_session_id: Set(Some(id)),
            ..Default::default()
        }
        .insert(&ctx.services().db)
        .await
        .map_err(WarpgateError::from)?;
        ctx.services()
            .create_auth_state(
                &id,
                "alice",
                crate::common::PROTOCOL_NAME,
                "",
                &[warpgate_common::auth::CredentialKind::Password],
                None,
                None,
            )
            .await?;
        session.set_bound_auth(crate::common::BoundSessionAuthorization {
            user_id: ALICE,
            username: "alice".into(),
            target_id: warpgate_common::TargetId(Uuid::new_v4()),
            hostname: "vm.example.com".into(),
        });
        Ok(describe(id, session))
    }

    /// A completed sign-in as bob, from its login entry on.
    #[handler]
    async fn login_as_bob(
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        crate::common::session_id_for_login(req, ctx.0)
            .await
            .map_err(poem::Error::from)?;
        crate::common::authorize_session(
            req,
            ctx.0,
            AuthStateUserInfo {
                id: BOB,
                username: "bob".into(),
            },
        )
        .await
        .map_err(poem::Error::from)?;
        let id = session.get_session_id().expect("a user session");
        Ok(describe(id, session))
    }

    /// The browser session's sign-in time, Unix seconds, or `none`.
    #[handler]
    fn signed_in_at(session: &Session) -> String {
        crate::session_storage::session_signed_in_at(session)
            .map_or_else(|| "none".to_owned(), |at| at.unix_timestamp().to_string())
    }

    /// Moves the session's sign-in time ten minutes back (well inside the
    /// default lifetime); returns it, Unix seconds.
    #[handler]
    fn backdate_sign_in(session: &Session) -> String {
        let at = OffsetDateTime::now_utc() - time::Duration::minutes(10);
        crate::session_storage::set_signed_in_at(session, at);
        at.unix_timestamp().to_string()
    }

    /// A new storage id for the session, its contents kept (as the session
    /// id cycling does).
    #[handler]
    async fn renew(
        session: &Session,
        jar: &poem::web::cookie::CookieJar,
        storage: Data<&SharedSessionStorage>,
    ) -> poem::Result<()> {
        storage
            .rotate_session_id(crate::common::storage_session_id(jar), session)
            .await
            .map_err(poem::Error::from)
    }

    /// What signing out leaves: a browser session with nothing in it.
    #[handler]
    fn sign_out(session: &Session) {
        session.clear();
    }

    /// Whether the browser session finds a login attempt of its own.
    #[handler]
    async fn auth_state(
        req: &Request,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let state = crate::common::get_auth_state_for_request(req, ctx.0)
            .await
            .map_err(poem::Error::from)?;
        Ok(state.is_some().to_string())
    }

    async fn app() -> impl Endpoint {
        let ctx = UnauthenticatedRequestContext::new(services().await).await;
        app_on(ctx, MemoryStorage::new())
    }

    fn app_on(ctx: UnauthenticatedRequestContext, storage: impl SessionStorage) -> impl Endpoint {
        app_with_cookie(ctx, storage, CookieConfig::default())
    }

    fn app_with_cookie(
        ctx: UnauthenticatedRequestContext,
        storage: impl SessionStorage,
        cookie: CookieConfig,
    ) -> impl Endpoint {
        let store: Store = SessionStore::new();
        Route::new()
            .at("/login", get(login_entry))
            .at("/other", get(other_entry))
            .at("/seed/other-user", get(seed_other_user))
            .at("/seed/gone-with-auth", get(seed_gone_with_auth))
            .at("/seed/ended-with-auth", get(seed_ended_with_auth))
            .at("/seed/bound", get(seed_bound))
            .at("/login-as-bob", get(login_as_bob))
            .at("/auth-state", get(auth_state))
            .at("/signed-in-at", get(signed_in_at))
            .at("/backdate-sign-in", get(backdate_sign_in))
            .at("/sign-out", get(sign_out))
            .at("/renew", get(renew))
            .data(store)
            .data(ctx)
            .with(ServerSession::new(cookie, storage))
    }

    fn cookie_pair(resp: &TestResponse) -> Option<String> {
        resp.0
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(ToOwned::to_owned)
    }

    /// Runs a seed endpoint; returns its cookie and the stale session's
    /// description.
    async fn seed(cli: &TestClient<impl Endpoint>, path: &str) -> (String, String) {
        let resp = cli.get(path).send().await;
        resp.assert_status_is_ok();
        let cookie = cookie_pair(&resp).expect("the seed sets a cookie");
        (cookie, resp.0.into_body().into_string().await.unwrap())
    }

    /// Asserts a login-path request on the stale cookie succeeds on a fresh
    /// session that carries no login, then that the cookie the browser holds
    /// afterwards resolves to that same replacement.
    async fn assert_login_replaces_stale_session(path: &str) {
        let cli = TestClient::new(app().await);
        let (cookie, stale) = seed(&cli, path).await;
        let stale_id = stale.split(' ').next().unwrap().to_owned();

        let resp = cli.get("/login").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        // Written back under the same cookie id: a forwarded login's cookie
        // changes never reach the browser, so a new id would be lost there.
        assert!(
            cookie_pair(&resp).is_none(),
            "the replacement was given a new cookie id"
        );
        let first = resp.0.into_body().into_string().await.unwrap();
        let (fresh_id, user) = first.split_once(' ').unwrap();
        assert_ne!(fresh_id, stale_id, "the stale session was reused");
        assert_eq!(user, "nobody", "the replacement kept the old login");

        // The replacement was written back: the browser's cookie now resolves
        // to it, on the login path and off it.
        for path in ["/login", "/other"] {
            let resp = cli.get(path).header("cookie", &cookie).send().await;
            resp.assert_status_is_ok();
            resp.assert_text(&first).await;
        }
    }

    /// [`bound_app`] under Warpgate's own session cookie, which a sign-in's
    /// change of session id reads.
    async fn signing_in_app() -> impl Endpoint {
        let services = services().await;
        let db = services.db.clone();
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let storage = SharedSessionStorage::new(db);
        app_with_cookie(ctx, storage.clone(), crate::common::session_cookie_config()).data(storage)
    }

    /// Sends a request with the browser's cookie and keeps any new cookie
    /// the response sets (a sign-in changes the session id).
    async fn browse(
        cli: &TestClient<impl Endpoint>,
        cookie: &mut Option<String>,
        path: &str,
    ) -> String {
        let mut request = cli.get(path);
        if let Some(cookie) = cookie.as_deref() {
            request = request.header("cookie", cookie);
        }
        let resp = request.send().await;
        resp.assert_status_is_ok();
        // The last cookie set with a value: a new session id may come after
        // the removal of the old one.
        let set = resp
            .0
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .filter(|pair| pair.split_once('=').is_some_and(|(_, v)| !v.is_empty()))
            .last()
            .map(ToOwned::to_owned);
        if let Some(set) = set {
            *cookie = Some(set);
        }
        resp.0.into_body().into_string().await.unwrap()
    }

    /// Signing in again as the same user on the same session (a step-up)
    /// keeps the session's sign-in time, and so its end.
    #[tokio::test]
    async fn a_step_up_keeps_the_sign_in_time() {
        let cli = TestClient::new(signing_in_app().await);
        let mut cookie = None;
        let first = browse(&cli, &mut cookie, "/login-as-bob").await;
        assert_ne!(browse(&cli, &mut cookie, "/signed-in-at").await, "none");

        let backdated = browse(&cli, &mut cookie, "/backdate-sign-in").await;
        let again = browse(&cli, &mut cookie, "/login-as-bob").await;
        assert_eq!(first, again, "the step-up changed the user session");
        assert_eq!(browse(&cli, &mut cookie, "/signed-in-at").await, backdated);
    }

    /// A new sign-in after signing out starts the lifetime again.
    #[tokio::test]
    async fn a_fresh_sign_in_starts_the_lifetime_again() {
        let cli = TestClient::new(signing_in_app().await);
        let mut cookie = None;
        browse(&cli, &mut cookie, "/login-as-bob").await;
        browse(&cli, &mut cookie, "/backdate-sign-in").await;
        browse(&cli, &mut cookie, "/sign-out").await;
        assert_eq!(browse(&cli, &mut cookie, "/signed-in-at").await, "none");

        browse(&cli, &mut cookie, "/login-as-bob").await;
        let at: i64 = browse(&cli, &mut cookie, "/signed-in-at")
            .await
            .parse()
            .unwrap();
        assert!((OffsetDateTime::now_utc().unix_timestamp() - at).abs() <= 5);
    }

    /// A new session id for the same session (session id cycling) keeps the
    /// sign-in time.
    #[tokio::test]
    async fn a_new_session_id_keeps_the_sign_in_time() {
        let cli = TestClient::new(signing_in_app().await);
        let mut cookie = None;
        browse(&cli, &mut cookie, "/login-as-bob").await;
        let backdated = browse(&cli, &mut cookie, "/backdate-sign-in").await;
        let before = cookie.clone();
        browse(&cli, &mut cookie, "/renew").await;
        assert_ne!(cookie, before, "the session id did not change");
        assert_eq!(browse(&cli, &mut cookie, "/signed-in-at").await, backdated);
    }

    #[tokio::test]
    async fn login_replaces_a_session_attributed_to_another_user() {
        assert_login_replaces_stale_session("/seed/other-user").await;
    }

    #[tokio::test]
    async fn login_replaces_a_gone_session_whose_cookie_is_logged_in() {
        assert_login_replaces_stale_session("/seed/gone-with-auth").await;
    }

    #[tokio::test]
    async fn login_replaces_an_ended_session_whose_cookie_is_logged_in() {
        assert_login_replaces_stale_session("/seed/ended-with-auth").await;
    }

    /// On the database-backed storage production uses, the replacement
    /// updates the browser session's stored row in place: it now names the
    /// replacement, and it was never removed — removing it would have ended
    /// the old user session, which it was the only backing of.
    #[tokio::test]
    async fn login_replacement_updates_the_stored_browser_session_in_place() {
        let services = services().await;
        let db = services.db.clone();
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let cli = TestClient::new(app_on(ctx, SharedSessionStorage::new(db.clone())));
        let (cookie, stale) = seed(&cli, "/seed/other-user").await;
        let stale_id = UserSessionId(stale.split(' ').next().unwrap().parse().unwrap());

        let resp = cli.get("/login").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        assert!(
            cookie_pair(&resp).is_none(),
            "the replacement was given a new cookie id"
        );
        let first = resp.0.into_body().into_string().await.unwrap();
        let (fresh_id, user) = first.split_once(' ').unwrap();
        let fresh_id = UserSessionId(fresh_id.parse().unwrap());
        assert_ne!(fresh_id, stale_id, "the stale session was reused");
        assert_eq!(user, "nobody", "the replacement kept the old login");

        let (_, storage_id) = cookie.split_once('=').unwrap();
        let row = HttpSession::Entity::find_by_id(storage_id.to_owned())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.user_session_id, Some(fresh_id));
        let stale_row = UserSession::Entity::find_by_id(stale_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stale_row.ended.is_none(),
            "the browser session's row was removed"
        );

        let resp = cli.get("/other").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        resp.assert_text(&first).await;
    }

    /// Off the login path the refusal is unchanged: a logged-in cookie naming
    /// a gone session is refused, not given a session of its own — the
    /// administrative close it outlived stays in force.
    #[tokio::test]
    async fn other_callers_still_refuse_a_gone_session_whose_cookie_is_logged_in() {
        for seed_path in ["/seed/gone-with-auth", "/seed/ended-with-auth"] {
            let cli = TestClient::new(app().await);
            let (cookie, _) = seed(&cli, seed_path).await;
            for _ in 0..2 {
                let resp = cli.get("/other").header("cookie", &cookie).send().await;
                resp.assert_status(poem::http::StatusCode::UNAUTHORIZED);
            }
        }
    }

    /// Likewise for a live session attributed to another user.
    #[tokio::test]
    async fn other_callers_still_refuse_a_session_attributed_to_another_user() {
        let cli = TestClient::new(app().await);
        let (cookie, _) = seed(&cli, "/seed/other-user").await;
        let resp = cli.get("/other").header("cookie", &cookie).send().await;
        resp.assert_status(poem::http::StatusCode::UNAUTHORIZED);
    }

    async fn user_session_ended(ctx_db: &sea_orm::DatabaseConnection, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(ctx_db)
            .await
            .unwrap()
            .is_none_or(|row| row.ended.is_some())
    }

    async fn bound_app() -> (impl Endpoint, sea_orm::DatabaseConnection) {
        let services = services().await;
        let db = services.db.clone();
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let storage = SharedSessionStorage::new(db.clone());
        (app_on(ctx, storage.clone()).data(storage), db)
    }

    /// A login started on a target-host session gets a user session of its
    /// own: the one the target-host session shares stays open.
    #[tokio::test]
    async fn login_on_a_target_host_session_starts_a_new_user_session() {
        let (app, db) = bound_app().await;
        let cli = TestClient::new(app);
        let (cookie, shared) = seed(&cli, "/seed/bound").await;
        let shared_id = UserSessionId(shared.split(' ').next().unwrap().parse().unwrap());

        let resp = cli.get("/login").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        let body = resp.0.into_body().into_string().await.unwrap();
        let (fresh_id, user) = body.split_once(' ').unwrap();
        assert_ne!(
            fresh_id,
            shared_id.to_string(),
            "the shared session was reused"
        );
        assert_eq!(user, "nobody");
        assert!(!user_session_ended(&db, shared_id).await);
    }

    /// Signing in as another user from a target-host session leaves the
    /// shared sign-in open.
    #[tokio::test]
    async fn another_users_login_on_a_target_host_session_keeps_the_shared_sign_in() {
        let (app, db) = bound_app().await;
        let cli = TestClient::new(app);
        let (cookie, shared) = seed(&cli, "/seed/bound").await;
        let shared_id = UserSessionId(shared.split(' ').next().unwrap().parse().unwrap());

        let resp = cli
            .get("/login-as-bob")
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_status_is_ok();
        let body = resp.0.into_body().into_string().await.unwrap();
        let (bob_id, user) = body.split_once(' ').unwrap();
        assert_ne!(bob_id, shared_id.to_string());
        assert_eq!(user, "bob");
        assert!(
            !user_session_ended(&db, shared_id).await,
            "the shared sign-in was ended"
        );
    }

    /// The control-plane sign-in's auth state, kept under the user session a
    /// target-host session names, is not that session's login attempt.
    #[tokio::test]
    async fn a_target_host_session_finds_no_auth_state_of_the_shared_sign_in() {
        let (app, _db) = bound_app().await;
        let cli = TestClient::new(app);
        let (cookie, _) = seed(&cli, "/seed/bound").await;
        let resp = cli
            .get("/auth-state")
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_status_is_ok();
        resp.assert_text("false").await;
    }
}
