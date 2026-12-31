use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::future::join_all;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter,
    QuerySelect,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, broadcast};
use tokio::time::{Instant, timeout_at};
use tracing::{error, warn};
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{
    NodeId, PostQuantumPolicy, Protocol, Target, UserId, UserSessionId, WarpgateError,
};
use warpgate_db_entities::{SessionApprovalRequest, TargetSession, UserSession};

use crate::cluster::NOTIFICATION_TIMEOUT;
use crate::rate_limiting::{RateLimiterRegistry, RateLimiterStackHandle};
use crate::{CachedParameter, SessionHandle, WarpgateServerHandle};

/// Session ids per query in [`State::close_local_sessions_ended_in_db`].
const RECONCILE_CHUNK: usize = 1000;

/// How long a close waits for live sessions that are busy (their state is
/// locked). The same time another node is given to close its own.
pub const SESSION_CLOSE_LIMIT: Duration = NOTIFICATION_TIMEOUT;

/// Example ids named when sessions were too busy to close.
const BUSY_EXAMPLES: usize = 3;

pub struct State {
    pub user_sessions: HashMap<UserSessionId, Arc<Mutex<UserSessionState>>>,
    /// Of those, the ones opened from a browser session, each with that session.
    /// It need not be known to this node.
    opened_from: HashMap<UserSessionId, UserSessionId>,
    db: DatabaseConnection,
    node_id: NodeId,
    rate_limiter_registry: Arc<Mutex<RateLimiterRegistry>>,
    change_sender: broadcast::Sender<()>,
    /// Every close this node is told of, of its own sessions or another node's.
    closes: broadcast::Sender<SessionsFilter>,
    post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
}

impl State {
    pub fn new(
        db: &DatabaseConnection,
        rate_limiter_registry: &Arc<Mutex<RateLimiterRegistry>>,
        node_id: NodeId,
        post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
    ) -> Arc<Mutex<Self>> {
        let sender = broadcast::channel(2).0;
        Arc::new(Mutex::new(Self {
            user_sessions: HashMap::new(),
            opened_from: HashMap::new(),
            db: db.clone(),
            node_id,
            rate_limiter_registry: rate_limiter_registry.clone(),
            change_sender: sender,
            closes: broadcast::channel(256).0,
            post_quantum_policy,
        }))
    }

    /// Registers a session with no owning node: it is a DB record any node
    /// may serve, kept alive by its own backing rather than this node's
    /// handle (a stored browser cookie session). The row's `node_id` is left
    /// unset — the only kind of session for which the orphan reaper looks
    /// elsewhere for liveness instead of this node's registration.
    pub async fn register_nonlocal_user_session(
        this: &Arc<Mutex<Self>>,
        protocol: Protocol,
        state: UserSessionStateInit,
    ) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
        Self::register_user_session_in(this, protocol, false, state, None, None).await
    }

    /// Registers a session bound to this node: it is kept alive by this
    /// node's handle alone, so the row must record an owner — unowned it
    /// would back nothing and the orphan reaper would end it mid-use.
    pub async fn register_node_local_user_session(
        this: &Arc<Mutex<Self>>,
        protocol: Protocol,
        state: UserSessionStateInit,
    ) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
        Self::register_user_session_in(this, protocol, true, state, None, None).await
    }

    /// Registers a web terminal or desktop of `user_info`, bound to this node and
    /// provisional ([`WarpgateServerHandle::mark_provisional`]). It ends with
    /// `opened_from`, the browser session it is opened from. That is `None` if
    /// there is none, as for a request with an API token.
    ///
    /// Refused with [`WarpgateError::UserSessionEnded`] if the browser session
    /// ends before this returns, on whichever node:
    ///
    /// - before the row is inserted: the insert is refused;
    /// - before the session is in this node's map, when the notice of the close
    ///   does not find it here: its row is ended, which is read last;
    /// - later: the notice finds it ([`Self::close_local_sessions`]).
    pub async fn register_web_client_session(
        this: &Arc<Mutex<Self>>,
        opened_from: Option<UserSessionId>,
        user_info: AuthStateUserInfo,
        protocol: Protocol,
        state: UserSessionStateInit,
    ) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
        let registered =
            Self::register_user_session_in(this, protocol, true, state, None, opened_from).await?;
        {
            let mut handle = registered.lock().await;
            // From here on a refusal drops the handle, which removes the row.
            handle.mark_provisional();
            handle.set_user_info(user_info).await?;
            let db = this.lock().await.db.clone();
            let open = UserSession::Entity::find_by_id(handle.user_session_id())
                .one(&db)
                .await?
                .is_some_and(|row| row.ended.is_none());
            if !open {
                return Err(WarpgateError::UserSessionEnded);
            }
        }
        Ok(registered)
    }

    async fn register_user_session_in(
        this: &Arc<Mutex<Self>>,
        protocol: Protocol,
        node_owned: bool,
        state: UserSessionStateInit,
        pre_auth: Option<PreAuth>,
        opened_from: Option<UserSessionId>,
    ) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
        // The global state lock is held only to read what the insert needs and
        // then to install the session, never across the database write; see
        // `remove_session`.
        let (db, node_id, change_sender) = {
            let self_ = this.lock().await;
            (self_.db.clone(), self_.node_id, self_.change_sender.clone())
        };
        let id = UserSessionId(Uuid::new_v4());

        // Read before the state is shared: locking a `UserSessionState` while
        // holding `State` is the reverse of the order everything else takes,
        // and is only safe here because nothing else can reach this one yet.
        // Not relying on that keeps the order true without an exception.
        let remote_address = state
            .remote_address
            .map_or_else(String::new, |address| address.to_string());
        let state = Arc::new(Mutex::new(UserSessionState::new(
            state,
            change_sender,
            pre_auth,
        )));

        {
            use sea_orm::ActiveValue::Set;

            let values = UserSession::ActiveModel {
                id: Set(id),
                started: Set(OffsetDateTime::now_utc()),
                remote_address: Set(remote_address),
                protocol: Set(protocol.to_string()),
                // An unowned session is served by any node; recording an owner
                // would make the reaper end it when this node goes away.
                node_id: Set(node_owned.then_some(node_id)),
                ..Default::default()
            };

            if let Some(opened_from) = opened_from {
                UserSession::insert_opened_from(&db, opened_from, values).await?;
            } else {
                values
                    .insert(&db)
                    .await
                    .context("Error inserting session")
                    .map_err(WarpgateError::from)?;
            }
        }

        let mut self_ = this.lock().await;
        if let Some(opened_from) = opened_from {
            self_.opened_from.insert(id, opened_from);
        }
        Ok(self_.install_user_session(this, id, state, protocol, node_owned))
    }

    /// Registers a user session and wraps its raw connection stream with the
    /// session rate limiters in one step, so a raw-TCP protocol cannot serve
    /// an unlimited stream by forgetting the wrap.
    ///
    /// `pre_auth` is the connection's unauthenticated phase. It ends when the
    /// login is finished and the session gets its user.
    ///
    /// The session is necessarily connection-bound: it is this socket, and it
    /// ends with it — which is also every raw-TCP protocol's default.
    pub async fn register_user_session_with_stream<S>(
        this: &Arc<Mutex<Self>>,
        protocol: Protocol,
        state: UserSessionStateInit,
        stream: S,
        pre_auth: PreAuth,
    ) -> Result<
        (
            Arc<Mutex<WarpgateServerHandle>>,
            impl AsyncRead + AsyncWrite + Unpin + Send + use<S>,
        ),
        WarpgateError,
    >
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let handle =
            Self::register_user_session_in(this, protocol, true, state, Some(pre_auth), None)
                .await?;
        let wrapped = handle.lock().await.wrap_stream(stream).await?;
        Ok((handle, wrapped))
    }

    /// Registers a non-owning local view of an existing user session: an HTTP
    /// browser session, or a Kubernetes session opened on another node. Inserts
    /// no row; the caller has validated it. Dropping the view detaches it
    /// without ending the session.
    pub async fn adopt_user_session(
        this: &Arc<Mutex<Self>>,
        id: UserSessionId,
        protocol: Protocol,
        state: UserSessionStateInit,
    ) -> Arc<Mutex<WarpgateServerHandle>> {
        let mut self_ = this.lock().await;
        let state = Arc::new(Mutex::new(UserSessionState::new(
            state,
            self_.change_sender.clone(),
            None,
        )));
        self_.install_user_session(this, id, state, protocol, false)
    }

    fn install_user_session(
        &mut self,
        owner: &Arc<Mutex<Self>>,
        id: UserSessionId,
        state: Arc<Mutex<UserSessionState>>,
        protocol: Protocol,
        node_owned: bool,
    ) -> Arc<Mutex<WarpgateServerHandle>> {
        self.user_sessions.insert(id, state.clone());
        let _ = self.change_sender.send(());
        Arc::new(Mutex::new(WarpgateServerHandle::new(
            id,
            self.db.clone(),
            owner.clone(),
            state,
            self.rate_limiter_registry.clone(),
            protocol,
            node_owned,
            self.node_id,
            self.post_quantum_policy.clone(),
        )))
    }

    /// Takes a session out of this node's maps.
    fn forget_user_session(&mut self, id: UserSessionId) {
        self.user_sessions.remove(&id);
        self.opened_from.remove(&id);
    }

    /// Closes this node's live sessions in `scope`, and those opened from a
    /// browser session in it, which need not be on this node. A session that
    /// closes because its sign-in or its user's sessions do is told so
    /// ([`SessionHandle::login_ended`]). Those that are free are
    /// closed at once; the busy ones are waited for side by side, for at most
    /// [`SESSION_CLOSE_LIMIT`] together.
    ///
    /// Returns the sessions still busy by then, which are not closed (one that was
    /// opened from a browser session in `scope` is named by its own id): the
    /// caller must not count them as done. For a [`SessionsFilter::User`] they
    /// include one whose user is not known yet, as it may be this user's.
    /// Closing a session again is harmless.
    pub async fn close_local_sessions(
        this: &Arc<Mutex<Self>>,
        scope: &SessionsFilter,
    ) -> Vec<UserSessionId> {
        let (db, opened, scope, mut waiting) = {
            let this = this.lock().await;
            let opened = this.opened_from_one_in(scope);
            let scope = scope.clone().with(&opened);
            // Fails when nobody watches, which is fine.
            let _ = this.closes.send(scope.clone());
            let sessions: Vec<_> = this
                .user_sessions
                .iter()
                .filter(|(id, _)| scope.may_include(**id))
                .map(|(id, state)| (*id, state.clone()))
                .collect();
            (this.db.clone(), opened, scope, sessions)
        };
        let close = |id, state: &UserSessionState| {
            if !scope.includes(id, state.user_info.as_ref().map(|user| user.id)) {
                return;
            }
            if opened.contains(&id) || !matches!(scope, SessionsFilter::Sessions { .. }) {
                state.handle.login_ended();
            } else {
                state.handle.close();
            }
        };
        let deadline = Instant::now() + SESSION_CLOSE_LIMIT;
        waiting.retain(|(id, state)| {
            state.try_lock().map_or(true, |state| {
                close(*id, &state);
                false
            })
        });
        if waiting.is_empty() {
            return vec![];
        }

        // Another user's busy session is no reason to wait. If the database
        // does not say whose they are, all of them are waited for.
        if let SessionsFilter::User { user_id } = &scope {
            let ids = waiting.iter().map(|(id, _)| *id).collect();
            if let Ok(Ok(others)) = timeout_at(deadline, of_other_users(&db, ids, *user_id)).await {
                waiting.retain(|(id, _)| !others.contains(id));
            }
        }

        let busy: Vec<UserSessionId> = join_all(waiting.iter().map(|(id, state)| async move {
            match timeout_at(deadline, state.lock()).await {
                Ok(state) => {
                    close(*id, &state);
                    None
                }
                Err(_) => Some(*id),
            }
        }))
        .await
        .into_iter()
        .flatten()
        .collect();
        if !busy.is_empty() {
            let examples: Vec<String> = busy
                .iter()
                .take(BUSY_EXAMPLES)
                .map(ToString::to_string)
                .collect();
            warn!(
                sessions = busy.len(),
                ?examples,
                limit = ?SESSION_CLOSE_LIMIT,
                "Some live sessions were too busy to close in time; they are left for a later sweep"
            );
        }
        busy
    }

    /// This node's live sessions that were opened from one of the listed
    /// sessions. None for a user or for all: those scopes include them already,
    /// as they have the same user.
    fn opened_from_one_in(&self, scope: &SessionsFilter) -> HashSet<UserSessionId> {
        let SessionsFilter::Sessions { ids } = scope else {
            return HashSet::new();
        };
        self.opened_from
            .iter()
            .filter(|(_, opened_from)| ids.contains(opened_from))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Closes every live session of this node whose database row is ended.
    ///
    /// Another node's reaper ends the rows of a node it believes dead, which
    /// this node may merely have been cut off from the database for longer
    /// than the heartbeat timeout. The sessions here keep running while their
    /// rows read as ended, and ticket revocation only looks at open rows, so
    /// nothing else would close them. One query per 1000 of this node's own
    /// live session ids, reading only the id column. A row that does not exist
    /// (yet) is left alone: a session being registered inserts its row before
    /// it enters the map, and a deleted provisional session leaves the map
    /// itself, so only an existing row with `ended` set proves the session
    /// was revoked.
    ///
    /// Closes through [`Self::close_local_sessions`], the path a remote close
    /// takes. Returns the ids closed: one that is too busy is not among them,
    /// and the next call tries it again.
    pub async fn close_local_sessions_ended_in_db(
        this: &Arc<Mutex<Self>>,
    ) -> Result<Vec<UserSessionId>, WarpgateError> {
        let (db, live) = {
            let this = this.lock().await;
            (
                this.db.clone(),
                this.user_sessions.keys().copied().collect::<Vec<_>>(),
            )
        };
        let mut ended: Vec<UserSessionId> = vec![];
        for chunk in live.chunks(RECONCILE_CHUNK) {
            let rows: Vec<UserSessionId> = UserSession::Entity::find()
                .select_only()
                .column(UserSession::Column::Id)
                .filter(UserSession::Column::Id.is_in(chunk.iter().copied()))
                .filter(UserSession::Column::Ended.is_not_null())
                .into_tuple()
                .all(&db)
                .await?;
            ended.extend(rows);
        }
        if ended.is_empty() {
            return Ok(ended);
        }
        for id in &ended {
            warn!(session_id = %id, "Closing a live session whose database row is ended");
        }
        let busy =
            Self::close_local_sessions(this, &SessionsFilter::Sessions { ids: ended.clone() })
                .await;
        ended.retain(|id| !busy.contains(id));
        Ok(ended)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.change_sender.subscribe()
    }

    /// Watches the closes this node is told of from now on. Every node is told
    /// of each, so this also shows those of sessions that live on another node.
    pub fn watch_closes(&self) -> SessionCloses {
        SessionCloses(self.closes.subscribe())
    }

    /// Removes a session that never completed authentication, deleting its row
    /// rather than marking it ended — see
    /// [`WarpgateServerHandle::mark_provisional`]. Target sessions started
    /// while still provisional (Kubernetes confirms only after admission) are
    /// part of the attempt and are discarded with it.
    ///
    /// The global state lock is held only to take the entry out of the map,
    /// never across the database writes: see [`Self::remove_session`].
    pub async fn discard_session(this: &Arc<Mutex<Self>>, id: UserSessionId) {
        let (db, change_sender) = {
            let mut this = this.lock().await;
            this.forget_user_session(id);
            (this.db.clone(), this.change_sender.clone())
        };

        if let Err(error) = TargetSession::Entity::delete_many()
            .filter(TargetSession::Column::UserSessionId.eq(id))
            .exec(&db)
            .await
        {
            error!(%error, %id, "Could not delete the session's target sessions from the DB");
        }
        if let Err(error) = UserSession::Entity::delete_by_id(id).exec(&db).await {
            error!(%error, %id, "Could not delete user session from the DB");
        }

        abandon_session_approvals(&db, id).await;

        let _ = change_sender.send(());
    }

    pub fn detach_user_session(
        &mut self,
        id: UserSessionId,
        session_state: &Arc<Mutex<UserSessionState>>,
    ) {
        if self
            .user_sessions
            .get(&id)
            .is_some_and(|state| Arc::ptr_eq(state, session_state))
        {
            self.forget_user_session(id);
        }
    }

    /// Ends a session: takes it out of this node's map and marks its row and
    /// its target sessions ended.
    ///
    /// The global state lock is held only to take the entry out of the map.
    /// Holding it across the database writes serialized every session's
    /// teardown and registration behind the slowest write: at a few sessions a
    /// second the teardown tasks queued without bound, each keeping its session
    /// state alive, and memory climbed until the process was killed.
    pub async fn remove_session(this: &Arc<Mutex<Self>>, id: UserSessionId) {
        // The row is ended whether or not this node still holds the state: a
        // handle dropped just before this call detaches the entry without
        // ending anything, and ending the row is the whole point of the call.
        let (db, change_sender) = {
            let mut this = this.lock().await;
            this.forget_user_session(id);
            (this.db.clone(), this.change_sender.clone())
        };

        if let Err(error) =
            crate::user_sessions::mark_ended_including_target_sessions(&db, id).await
        {
            error!(%error, %id, "Could not end user session in the DB");
        }

        let _ = change_sender.send(());
    }
}

/// Those of `ids` that the database attributes to a user other than `user_id`.
/// An attribution never changes, so none of them can become `user_id`'s.
async fn of_other_users(
    db: &DatabaseConnection,
    ids: Vec<UserSessionId>,
    user_id: UserId,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    Ok(UserSession::Entity::find()
        .select_only()
        .column(UserSession::Column::Id)
        .filter(UserSession::Column::Id.is_in(ids))
        .filter(UserSession::Column::UserId.ne(user_id))
        .into_tuple()
        .all(db)
        .await?)
}

async fn abandon_session_approvals(db: &DatabaseConnection, id: UserSessionId) {
    if let Err(error) = SessionApprovalRequest::abandon_requests_for_session(db, id).await {
        error!(%error, %id, "Could not close the session's approval requests");
    }
}

#[derive(Clone)]
pub struct SharedSessionHandle {
    inner: Arc<std::sync::Mutex<Box<dyn SessionHandle + Send + Sync>>>,
}

impl SharedSessionHandle {
    fn new(handle: Box<dyn SessionHandle + Send + Sync>) -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(handle)),
        }
    }

    pub fn close(&self) {
        match self.inner.lock() {
            Ok(mut handle) => handle.close(),
            Err(error) => error!(%error, "Could not lock session close handle"),
        }
    }

    pub fn login_ended(&self) {
        match self.inner.lock() {
            Ok(mut handle) => handle.login_ended(),
            Err(error) => error!(%error, "Could not lock session close handle"),
        }
    }
}

pub struct UserSessionState {
    pub remote_address: Option<SocketAddr>,
    pub user_info: Option<AuthStateUserInfo>,
    pub handle: SharedSessionHandle,
    /// The target this session's connection streams are limited against.
    /// Set when a target session starts and never unset — a stream serves at
    /// most one target for its whole life.
    pub target: Option<Target>,
    change_sender: broadcast::Sender<()>,
    pub rate_limiter_handles: Vec<RateLimiterStackHandle>,
    /// The connection's unauthenticated phase. `None` for sessions that are not
    /// a single connection
    pre_auth: Option<PreAuth>,
}

// not Condition because it matches both against DB and active session list
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionsFilter {
    Sessions { ids: Vec<UserSessionId> },
    User { user_id: UserId },
    All,
}

/// What a watch learns from [`SessionCloses::closed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseNotice {
    /// One of the sessions is closed.
    Closed,
    /// It fell behind, and closes were missed. One of them may have been of these
    /// sessions, which their rows tell: a row is ended before anyone is told.
    Missed,
}

/// The closes of sessions a node is told of, see [`State::watch_closes`].
pub struct SessionCloses(broadcast::Receiver<SessionsFilter>);

impl SessionCloses {
    /// Resolves when one of the sessions `ids` is closed, or all of `user_id`, and
    /// when closes were missed. The watch can then go on.
    pub async fn closed(&mut self, ids: &[UserSessionId], user_id: Option<UserId>) -> CloseNotice {
        loop {
            let scope = match self.0.recv().await {
                Ok(scope) => scope,
                Err(broadcast::error::RecvError::Lagged(_)) => return CloseNotice::Missed,
                Err(broadcast::error::RecvError::Closed) => return CloseNotice::Closed,
            };
            let included = match &scope {
                SessionsFilter::Sessions { ids: closed } => {
                    closed.iter().any(|id| ids.contains(id))
                }
                SessionsFilter::User { user_id: closed } => user_id == Some(*closed),
                SessionsFilter::All => true,
            };
            if included {
                return CloseNotice::Closed;
            }
        }
    }
}

impl SessionsFilter {
    /// The same scope, with `more` among the listed sessions.
    fn with(mut self, more: &HashSet<UserSessionId>) -> Self {
        if let Self::Sessions { ids } = &mut self {
            ids.extend(more);
        }
        self
    }

    fn includes(&self, id: UserSessionId, user_id: Option<UserId>) -> bool {
        match self {
            Self::Sessions { ids } => ids.contains(&id),
            Self::User { user_id: target } => user_id == Some(*target),
            Self::All => true,
        }
    }

    /// Whether the session can be in scope, going by its id alone.
    fn may_include(&self, id: UserSessionId) -> bool {
        match self {
            Self::Sessions { ids } => ids.contains(&id),
            Self::User { .. } | Self::All => true,
        }
    }

    fn condition(&self) -> Condition {
        match self {
            Self::Sessions { ids } => {
                Condition::all().add(UserSession::Column::Id.is_in(ids.iter().copied()))
            }
            Self::User { user_id } => {
                Condition::all().add(UserSession::Column::UserId.eq(*user_id))
            }
            Self::All => Condition::all(),
        }
    }

    pub async fn revoke(&self, db: &DatabaseConnection) -> Result<(), WarpgateError> {
        crate::user_sessions::revoke_open_matching(db, self.condition()).await?;
        Ok(())
    }
}

pub struct UserSessionStateInit {
    pub remote_address: Option<SocketAddr>,
    pub handle: Box<dyn SessionHandle + Send + Sync>,
}

impl UserSessionState {
    fn new(
        init: UserSessionStateInit,
        change_sender: broadcast::Sender<()>,
        pre_auth: Option<PreAuth>,
    ) -> Self {
        Self {
            remote_address: init.remote_address,
            user_info: None,
            handle: SharedSessionHandle::new(init.handle),
            target: None,
            change_sender,
            rate_limiter_handles: vec![],
            pre_auth,
        }
    }

    pub(crate) const fn pre_auth(&self) -> Option<&PreAuth> {
        self.pre_auth.as_ref()
    }

    pub fn emit_change(&self) {
        let _ = self.change_sender.send(());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod web_client_tests;

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ColumnTrait, Database, PaginatorTrait, QueryFilter};
    use warpgate_common::{
        TargetHTTPOptions, TargetId, TargetOptions, TargetSessionId, Tls, UserSessionId,
    };
    use warpgate_db_entities::Parameters;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;
    use warpgate_tls::TlsCryptoLevel;

    use super::*;
    use crate::TargetSessionStart;

    struct TestHandle;

    impl SessionHandle for TestHandle {
        fn close(&mut self) {}
    }

    pub(super) fn target() -> Target {
        Target {
            id: TargetId(Uuid::new_v4()),
            name: "web".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Http(TargetHTTPOptions {
                url: "http://target".into(),
                tls: Tls::default(),
                headers: Default::default(),
                external_host: None,
                single_websocket: false,
                path_allowlist: None,
                websocket_paths: None,
                signed_statement: false,
                sign_out_return: None,
                public: false,
                unix_socket: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        }
    }

    /// A user that exists, as a completing sign-in requires
    pub(super) async fn existing_user(db: &DatabaseConnection) -> AuthStateUserInfo {
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;

        let user_info = AuthStateUserInfo {
            id: UserId(Uuid::new_v4()),
            username: "alice".into(),
        };
        warpgate_db_entities::User::ActiveModel {
            id: Set(user_info.id),
            username: Set(user_info.username.clone()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        user_info
    }

    async fn kubernetes_session(state: &Arc<Mutex<State>>) -> Arc<Mutex<WarpgateServerHandle>> {
        State::register_node_local_user_session(
            state,
            Protocol::Kubernetes,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap()
    }

    pub(super) async fn test_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    /// Reads the stored policy on every access
    fn stored_policy(db: &DatabaseConnection) -> Arc<CachedParameter<PostQuantumPolicy>> {
        Arc::new(CachedParameter::every(
            std::time::Duration::ZERO,
            db.clone(),
            |db| Box::pin(Parameters::Entity::post_quantum_policy(db)),
        ))
    }

    pub(super) fn test_state(db: &DatabaseConnection) -> Arc<Mutex<State>> {
        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        State::new(
            db,
            &rate_limiters,
            NodeId(Uuid::new_v4()),
            stored_policy(db),
        )
    }

    #[tokio::test]
    async fn a_policy_set_after_the_authorization_applies_at_admission() {
        use sea_orm::ActiveValue::Set;

        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_nonlocal_user_session(
            &state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let authorization = crate::TargetAuthorization::new(
            existing_user(&db).await,
            target(),
            Protocol::Http,
            None,
        )
        .narrow::<TargetHTTPOptions>()
        .unwrap();

        let mut parameters: Parameters::ActiveModel =
            Parameters::Entity::get(&db).await.unwrap().into();
        parameters.post_quantum_only_targets = Set([Protocol::Http].into_iter().collect());
        parameters.update(&db).await.unwrap();

        let started = parent
            .lock()
            .await
            .start_target_session(authorization)
            .await
            .unwrap();
        let TargetSessionStart::Started(admitted) = started else {
            panic!("the target needs no approval");
        };
        assert_eq!(
            admitted.options().tls.crypto_level,
            TlsCryptoLevel::PostQuantumOnly
        );
        assert_eq!(
            admitted.target().options,
            TargetOptions::Http(admitted.options().clone())
        );
    }

    /// A revoked login must not keep serving: an administrative close ends the
    /// row on whichever node runs it, and a node that still holds a view of
    /// the session has to refuse rather than open something new under it.
    #[tokio::test]
    async fn an_ended_login_cannot_open_a_target_session() {
        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_nonlocal_user_session(
            &state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        parent
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await
            .unwrap();
        let parent_id = parent.lock().await.user_session_id();

        // Closed elsewhere in the cluster: only the row changes here.
        crate::user_sessions::mark_ended_including_target_sessions(&db, parent_id)
            .await
            .unwrap();

        let refused = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info,
                target(),
                Protocol::Http,
                None,
            ))
            .await;
        assert!(matches!(refused, Err(WarpgateError::UserSessionEnded)));
    }

    /// The target, a user holding a role that grants it, the role, and a
    /// ticket of the given origin for them.
    async fn role_and_ticket(
        db: &DatabaseConnection,
        origin: warpgate_db_entities::Ticket::TicketOrigin,
    ) -> (Target, AuthStateUserInfo, warpgate_common::RoleId, Uuid) {
        let (ticket_id, user_id, target_id, role_id) =
            crate::approvals::tests::ticket_with_the_users_role(db, origin).await;
        let target = Target {
            id: target_id,
            ..target()
        };
        let user_info = AuthStateUserInfo {
            id: user_id,
            username: format!("user-{user_id}"),
        };
        (target, user_info, role_id, ticket_id)
    }

    async fn http_session(state: &Arc<Mutex<State>>) -> Arc<Mutex<WarpgateServerHandle>> {
        State::register_nonlocal_user_session(
            state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap()
    }

    async fn target_session_rows(db: &DatabaseConnection, id: UserSessionId) -> u64 {
        TargetSession::Entity::find()
            .filter(TargetSession::Column::UserSessionId.eq(id))
            .count(db)
            .await
            .unwrap()
    }

    /// An approved session of a role-access ticket is refused at registration
    /// once the user's role is revoked, leaves no target session, and is
    /// admitted again when the role is back. An admin-issued ticket is not
    /// tied to the role.
    #[tokio::test]
    async fn registering_an_approved_role_access_ticket_session_needs_the_role() {
        use warpgate_db_entities::Ticket::TicketOrigin;

        use crate::approvals::tests::set_role_revoked;

        let db = test_db().await;
        let state = test_state(&db);

        for (origin, needs_role) in [
            (TicketOrigin::RoleAccess, true),
            (TicketOrigin::AdminIssued, false),
        ] {
            let (target, user_info, role_id, ticket_id) = role_and_ticket(&db, origin).await;
            let user_id = user_info.id;
            let parent = http_session(&state).await;
            let parent_id = parent.lock().await.user_session_id();
            let approved = || {
                crate::ApprovedTarget::new(crate::TargetAuthorization::new(
                    user_info.clone(),
                    target.clone(),
                    Protocol::Http,
                    Some(ticket_id),
                ))
            };

            set_role_revoked(&db, user_id, role_id, true).await;
            let result = parent
                .lock()
                .await
                .register_approved_target_session(approved())
                .await;
            if needs_role {
                assert!(
                    matches!(result, Err(WarpgateError::InvalidTicket(id)) if id == ticket_id),
                    "{origin:?}: {:?}",
                    result.map(|_| ())
                );
                assert_eq!(target_session_rows(&db, parent_id).await, 0);
                set_role_revoked(&db, user_id, role_id, false).await;
                parent
                    .lock()
                    .await
                    .register_approved_target_session(approved())
                    .await
                    .unwrap();
            } else {
                result.unwrap();
            }
            assert_eq!(target_session_rows(&db, parent_id).await, 1, "{origin:?}");
        }
    }

    /// A session authorized on the user's role access (no ticket) is recorded
    /// while the role is held. If the role is revoked after the authorization,
    /// a new session is refused with no row written, while one that already
    /// has its row is looked up as before.
    #[tokio::test]
    async fn a_role_access_session_is_not_created_once_the_role_is_revoked() {
        let db = test_db().await;
        let state = test_state(&db);
        let (target, user_info, role_id, _) =
            role_and_ticket(&db, warpgate_db_entities::Ticket::TicketOrigin::AdminIssued).await;
        let user_id = user_info.id;
        let provider = crate::DatabaseConfigProvider::without_policy(&db);
        let identity =
            crate::AuthorizedIdentity::for_authenticated_session(user_info, Protocol::Http);
        let mut authorizations = vec![];
        for _ in 0..3 {
            authorizations.push(
                crate::authorize_for_target(&provider, &identity, target.clone())
                    .await
                    .unwrap()
                    .expect("the user holds the role"),
            );
        }
        let first = http_session(&state).await;
        let second = http_session(&state).await;

        first
            .lock()
            .await
            .start_target_session(authorizations.pop().unwrap())
            .await
            .map(|_| ())
            .unwrap();

        crate::approvals::tests::set_role_revoked(&db, user_id, role_id, true).await;

        let refused = second
            .lock()
            .await
            .start_target_session(authorizations.pop().unwrap())
            .await
            .map(|_| ());
        assert!(
            matches!(refused, Err(WarpgateError::InvalidTarget)),
            "{refused:?}"
        );
        let second_id = second.lock().await.user_session_id();
        assert_eq!(target_session_rows(&db, second_id).await, 0);

        first
            .lock()
            .await
            .start_target_session(authorizations.pop().unwrap())
            .await
            .map(|_| ())
            .unwrap();
    }

    /// Whichever of opening a target session and ending its user session wins,
    /// no target session is left open under the ended user session.
    #[tokio::test]
    async fn target_open_racing_session_end_cannot_leave_an_open_access() {
        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_nonlocal_user_session(
            &state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        parent
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await
            .unwrap();
        let parent_id = parent.lock().await.user_session_id();
        let access_target = target();

        let opening = TargetSession::open_or_lookup(
            &db,
            warpgate_common::TargetSessionId(Uuid::new_v4()),
            parent_id,
            &access_target,
            None,
            None,
            None,
        );
        let ending = crate::user_sessions::mark_ended_including_target_sessions(&db, parent_id);
        let (opened, ended) = tokio::join!(opening, ending);

        ended.unwrap();
        assert!(opened.is_ok() || matches!(opened, Err(WarpgateError::UserSessionEnded)));
        assert_eq!(
            TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(parent_id))
                .filter(TargetSession::Column::Ended.is_null())
                .count(&db)
                .await
                .unwrap(),
            0
        );
    }

    /// Dropping the last handle of a node-owned session ends the session and
    /// every access recorded under it — the audit trail's "ended" comes from
    /// this, not from any per-access teardown.
    #[tokio::test]
    async fn dropping_the_handle_ends_the_session_and_its_accesses() {
        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_node_local_user_session(
            &state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        parent
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await
            .unwrap();

        let target_session_id = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info,
                target(),
                Protocol::Ssh,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();

        // The only reference the connection would have held.
        drop(parent);

        // Teardown runs on a spawned task; poll for it.
        for _ in 0..50 {
            let child = TargetSession::Entity::find_by_id(target_session_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
            if child.ended.is_some() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("target session row was not ended");
    }

    #[tokio::test]
    async fn user_session_reuses_its_target_session_per_target() {
        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_nonlocal_user_session(
            &state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        parent
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await
            .unwrap();
        let parent_id: UserSessionId = parent.lock().await.user_session_id();
        let other_target = target();
        let target = target();

        let first_id = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info.clone(),
                target.clone(),
                Protocol::Http,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();
        let second_id = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info.clone(),
                target.clone(),
                Protocol::Http,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();
        assert_eq!(first_id, second_id);
        assert_eq!(
            TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(parent_id))
                .count(&db)
                .await
                .unwrap(),
            1
        );

        let other_id = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info,
                other_target,
                Protocol::Http,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();
        assert_ne!(first_id, other_id);
        assert_eq!(
            TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(parent_id))
                .count(&db)
                .await
                .unwrap(),
            2
        );
    }

    /// A node adopting a shared session (created elsewhere, or detached here)
    /// has no memory of the row another node already recorded for this target;
    /// the unique (user session, target) pair makes it reuse that row rather
    /// than record a duplicate.
    #[tokio::test]
    async fn adopted_user_session_reuses_the_live_target_session_row() {
        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_nonlocal_user_session(
            &state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        let parent_id: UserSessionId = parent.lock().await.user_session_id();
        let target = target();

        let first_id = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info.clone(),
                target.clone(),
                Protocol::Http,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();

        let adopted = State::adopt_user_session(
            &state,
            parent_id,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await;
        let adopted_id = adopted
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info,
                target,
                Protocol::Http,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();

        assert_eq!(first_id, adopted_id);
        assert_eq!(
            TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(parent_id))
                .count(&db)
                .await
                .unwrap(),
            1
        );

        // The adopting view detaching must not end the shared row.
        drop(adopted);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            TargetSession::Entity::find_by_id(first_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .ended
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_kubernetes_claim_is_won_once_and_replaced_only_as_inspected() {
        use warpgate_db_entities::KubernetesSession::{self, Claim};

        let db = test_db().await;
        let state = test_state(&db);
        let first = kubernetes_session(&state).await;
        let first = first.lock().await.user_session_id();
        let second = kubernetes_session(&state).await;
        let second = second.lock().await.user_session_id();
        let now = OffsetDateTime::now_utc();

        let claim =
            |session, replacing| KubernetesSession::claim(&db, "k", session, now, replacing);
        assert!(matches!(claim(first, None).await.unwrap(), Claim::Won));
        assert!(matches!(
            claim(second, None).await.unwrap(),
            Claim::Lost(row) if row.user_session_id == first
        ));
        assert!(matches!(
            claim(second, Some(UserSessionId(Uuid::new_v4()))).await.unwrap(),
            Claim::Lost(row) if row.user_session_id == first
        ));
        assert!(matches!(
            claim(second, Some(first)).await.unwrap(),
            Claim::Won
        ));

        // The replaced claimant can no longer record an admission.
        let admitted = TargetSessionId(Uuid::new_v4());
        KubernetesSession::admit(&db, "k", first, admitted)
            .await
            .unwrap();
        let row = KubernetesSession::Entity::find_by_id("k")
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.target_session_id, None);
        KubernetesSession::admit(&db, "k", second, admitted)
            .await
            .unwrap();
        let row = KubernetesSession::Entity::find_by_id("k")
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.target_session_id, Some(admitted));
    }

    #[tokio::test]
    async fn the_kubernetes_claim_sweep_keeps_only_live_claims() {
        use warpgate_db_entities::KubernetesSession;

        let db = test_db().await;
        let state = test_state(&db);
        let now = OffsetDateTime::now_utc();
        let cutoff = now - time::Duration::minutes(30);

        let live = kubernetes_session(&state).await;
        let live = live.lock().await.user_session_id();
        KubernetesSession::claim(&db, "live", live, now, None)
            .await
            .unwrap();

        let aged = kubernetes_session(&state).await;
        let aged = aged.lock().await.user_session_id();
        KubernetesSession::claim(&db, "aged", aged, cutoff - time::Duration::seconds(1), None)
            .await
            .unwrap();

        let ended = kubernetes_session(&state).await;
        let ended = ended.lock().await.user_session_id();
        KubernetesSession::claim(&db, "ended", ended, now, None)
            .await
            .unwrap();
        crate::user_sessions::mark_ended_including_target_sessions(&db, ended)
            .await
            .unwrap();

        // Abandoned before admission: the provisional parent row is deleted.
        let gone = UserSessionId(Uuid::new_v4());
        KubernetesSession::claim(&db, "gone", gone, now, None)
            .await
            .unwrap();
        let (_, parent) = KubernetesSession::find_with_parent(&db, "gone")
            .await
            .unwrap()
            .unwrap();
        assert!(parent.is_none());

        assert_eq!(KubernetesSession::sweep(&db, cutoff).await.unwrap(), 3);
        let left: Vec<_> = KubernetesSession::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.key)
            .collect();
        assert_eq!(left, ["live"]);
    }

    #[tokio::test]
    async fn a_node_owned_session_joined_elsewhere_lives_with_its_owner() {
        let db = test_db().await;
        let opener_node = test_state(&db);
        let joining_node = test_state(&db);
        let user_info = existing_user(&db).await;
        let target = target();
        let authorization = || {
            crate::TargetAuthorization::new(
                user_info.clone(),
                target.clone(),
                Protocol::Kubernetes,
                None,
            )
        };

        let owner = kubernetes_session(&opener_node).await;
        let session_id = owner.lock().await.user_session_id();
        let opened = owner
            .lock()
            .await
            .start_target_session(authorization())
            .await
            .unwrap()
            .started()
            .id();

        let view = State::adopt_user_session(
            &joining_node,
            session_id,
            Protocol::Kubernetes,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await;
        let joined = view
            .lock()
            .await
            .start_target_session(authorization())
            .await
            .unwrap()
            .started()
            .id();
        assert_eq!(opened, joined);

        let ended = || async {
            UserSession::Entity::find_by_id(session_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .ended
                .is_some()
        };
        drop(view);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!ended().await);

        drop(owner);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(ended().await);
    }

    #[tokio::test]
    async fn nodes_racing_a_shared_target_session_adopt_one_row() {
        let db = test_db().await;
        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let first_state = State::new(
            &db,
            &rate_limiters,
            NodeId(Uuid::new_v4()),
            stored_policy(&db),
        );
        let second_state = State::new(
            &db,
            &rate_limiters,
            NodeId(Uuid::new_v4()),
            stored_policy(&db),
        );
        let first_parent = State::register_nonlocal_user_session(
            &first_state,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        first_parent
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await
            .unwrap();
        let parent_id = first_parent.lock().await.user_session_id();
        let second_parent = State::adopt_user_session(
            &second_state,
            parent_id,
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await;
        let target = target();
        let first_authorization = crate::TargetAuthorization::new(
            user_info.clone(),
            target.clone(),
            Protocol::Http,
            None,
        );
        let second_authorization =
            crate::TargetAuthorization::new(user_info, target, Protocol::Http, None);

        let first = async {
            first_parent
                .lock()
                .await
                .start_target_session(first_authorization)
                .await
                .unwrap()
                .started()
                .id()
        };
        let second = async {
            second_parent
                .lock()
                .await
                .start_target_session(second_authorization)
                .await
                .unwrap()
                .started()
                .id()
        };
        let (first_id, second_id) = tokio::join!(first, second);

        assert_eq!(first_id, second_id);
        assert_eq!(
            TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(parent_id))
                .count(&db)
                .await
                .unwrap(),
            1
        );
    }

    /// Which constructor a session registers through — not its protocol — is
    /// what decides whether the row records an owning node, the only thing the
    /// reaper reads. An HTTP session held open by a node-local handle (a
    /// header-borne ticket's) records its owner and so is not swept as an
    /// unbacked orphan.
    #[tokio::test]
    async fn registration_kind_decides_the_owning_node() {
        let db = test_db().await;
        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let node_id = NodeId(Uuid::new_v4());
        let state = State::new(&db, &rate_limiters, node_id, stored_policy(&db));

        let init = || UserSessionStateInit {
            remote_address: None,
            handle: Box::new(TestHandle),
        };
        let node_of = async |handle: &Arc<Mutex<WarpgateServerHandle>>| {
            let id = handle.lock().await.user_session_id();
            UserSession::Entity::find_by_id(id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .node_id
        };

        let cookie_backed = State::register_nonlocal_user_session(&state, Protocol::Http, init())
            .await
            .unwrap();
        assert_eq!(node_of(&cookie_backed).await, None);

        let node_local = State::register_node_local_user_session(&state, Protocol::Http, init())
            .await
            .unwrap();
        assert_eq!(node_of(&node_local).await, Some(node_id));
    }

    #[tokio::test]
    async fn direct_target_session_has_independent_state() {
        let db = test_db().await;
        let state = test_state(&db);
        let parent = State::register_node_local_user_session(
            &state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(TestHandle),
            },
        )
        .await
        .unwrap();
        let user_info = existing_user(&db).await;
        parent
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await
            .unwrap();
        let parent_id = parent.lock().await.user_session_id();
        let target = target();
        let wrong_user = AuthStateUserInfo {
            id: UserId(Uuid::new_v4()),
            username: "mallory".into(),
        };
        assert!(
            parent
                .lock()
                .await
                .start_target_session(crate::TargetAuthorization::new(
                    wrong_user,
                    target.clone(),
                    Protocol::Ssh,
                    None,
                ))
                .await
                .is_err()
        );
        assert!(
            parent
                .lock()
                .await
                .start_target_session(crate::TargetAuthorization::new(
                    user_info.clone(),
                    target.clone(),
                    Protocol::Http,
                    None,
                ))
                .await
                .is_err()
        );
        let admitted = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info.clone(),
                target.clone(),
                Protocol::Ssh,
                None,
            ))
            .await
            .unwrap()
            .started();

        let target_session_id = admitted.id();
        let approved = admitted.into_approved();

        assert_eq!(approved.target(), &target);
        let row = TargetSession::Entity::find_by_id(target_session_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.user_session_id, parent_id);
        // The ids are independent: nothing may rely on a child sharing its
        // parent's UUID.
        assert_ne!(target_session_id.0, parent_id.0);

        let again_id = parent
            .lock()
            .await
            .start_target_session(crate::TargetAuthorization::new(
                user_info,
                target,
                Protocol::Ssh,
                None,
            ))
            .await
            .unwrap()
            .started()
            .id();
        assert_eq!(again_id, target_session_id);
    }

    /// A migrated on-disk database in WAL mode, as in production, with a busy
    /// timeout far longer than any wait in these tests. In-memory SQLite has
    /// no write lock to contend for.
    pub(super) async fn file_db(dir: &tempfile::TempDir) -> DatabaseConnection {
        use sea_orm::SqlxSqliteConnector;
        use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

        set_config_migration_values(ConfigMigrationValues::default());
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("db.sqlite3"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(30));
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .unwrap();
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        migrate_database(&db).await.unwrap();
        db
    }

    /// Takes the database's write lock on one pooled connection.
    pub(super) async fn hold_write_lock(
        db: &DatabaseConnection,
    ) -> sea_orm::sqlx::pool::PoolConnection<sea_orm::sqlx::Sqlite> {
        let mut holder = db.get_sqlite_connection_pool().acquire().await.unwrap();
        sea_orm::sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        holder
    }

    pub(super) async fn release_write_lock(
        mut holder: sea_orm::sqlx::pool::PoolConnection<sea_orm::sqlx::Sqlite>,
    ) {
        sea_orm::sqlx::query("COMMIT")
            .execute(&mut *holder)
            .await
            .unwrap();
    }

    /// While a session's insert waits for the database's write lock, the
    /// state's mutex is free: other sessions can start and end.
    #[tokio::test]
    async fn registering_a_session_does_not_hold_the_state_lock_across_the_insert() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        let state = test_state(&db);

        let holder = hold_write_lock(&db).await;
        let registering = tokio::spawn({
            let state = state.clone();
            async move { kubernetes_session(&state).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !registering.is_finished(),
            "the insert must wait for the write lock"
        );

        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), state.lock())
            .await
            .expect("the state lock was held across the insert");

        release_write_lock(holder).await;
        let _handle = registering.await.unwrap();
    }

    /// Ending and discarding a session wait for the write lock outside the
    /// state's mutex too.
    #[tokio::test]
    async fn ending_a_session_does_not_hold_the_state_lock_across_the_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        let state = test_state(&db);
        let ended = kubernetes_session(&state).await;
        let discarded = kubernetes_session(&state).await;
        let ended_id = ended.lock().await.user_session_id();
        let discarded_id = discarded.lock().await.user_session_id();

        let holder = hold_write_lock(&db).await;
        let ending = tokio::spawn({
            let state = state.clone();
            async move { State::remove_session(&state, ended_id).await }
        });
        let discarding = tokio::spawn({
            let state = state.clone();
            async move { State::discard_session(&state, discarded_id).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!ending.is_finished() && !discarding.is_finished());

        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), state.lock())
            .await
            .expect("the state lock was held across the writes");

        release_write_lock(holder).await;
        ending.await.unwrap();
        discarding.await.unwrap();
        // The handles are dropped last: their teardown would end the rows again.
        drop((ended, discarded));
    }

    struct CountingHandle(Arc<std::sync::atomic::AtomicUsize>);

    impl SessionHandle for CountingHandle {
        fn close(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn counted_session(
        state: &Arc<Mutex<State>>,
    ) -> (
        Arc<Mutex<WarpgateServerHandle>>,
        UserSessionId,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handle = State::register_node_local_user_session(
            state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(CountingHandle(closed.clone())),
            },
        )
        .await
        .unwrap();
        let id = handle.lock().await.user_session_id();
        (handle, id, closed)
    }

    /// Closing by id reaches exactly the listed sessions' live handles, and an
    /// id this node holds no handle for is skipped rather than an error.
    #[tokio::test]
    async fn closing_by_ids_closes_only_the_listed_sessions() {
        let db = test_db().await;
        let state = test_state(&db);
        let first = counted_session(&state).await;
        let second = counted_session(&state).await;

        let elsewhere = UserSessionId(Uuid::new_v4());
        State::close_local_sessions(
            &state,
            &SessionsFilter::Sessions {
                ids: vec![first.1, elsewhere],
            },
        )
        .await;

        assert_eq!(first.2.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(second.2.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A watch that has fallen behind no longer has the oldest closes. It says so,
    /// as one of them may have been about its session, and goes on.
    #[tokio::test]
    async fn a_watch_that_missed_closes_says_so_and_goes_on() {
        let state = test_state(&test_db().await);
        let watched = UserSessionId(Uuid::new_v4());
        let close = async |id| {
            let scope = SessionsFilter::Sessions { ids: vec![id] };
            State::close_local_sessions(&state, &scope).await;
        };
        let limit = std::time::Duration::from_millis(500);

        let mut closes = state.lock().await.watch_closes();
        close(UserSessionId(Uuid::new_v4())).await;
        let closed = tokio::time::timeout(limit, closes.closed(&[watched], None)).await;
        assert!(closed.is_err(), "closed with another session");

        close(watched).await;
        // More than wait for a watch.
        for _ in 0..1000 {
            close(UserSessionId(Uuid::new_v4())).await;
        }
        let mut told = async || {
            tokio::time::timeout(limit, closes.closed(&[watched], None))
                .await
                .ok()
        };
        assert_eq!(told().await, Some(CloseNotice::Missed));
        // Those still there are of other sessions.
        assert_eq!(told().await, None);
        close(watched).await;
        assert_eq!(told().await, Some(CloseNotice::Closed));
    }

    /// A live session whose row another node's reaper ended is closed by the
    /// reconcile; one with an open row, or with no row yet, is left alone.
    #[tokio::test]
    async fn reconcile_closes_live_sessions_whose_row_is_ended() {
        let db = test_db().await;
        let state = test_state(&db);
        let first = counted_session(&state).await;
        let second = counted_session(&state).await;

        // A session in the map whose row is not committed yet
        let uncommitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _uncommitted_handle = State::adopt_user_session(
            &state,
            UserSessionId(Uuid::new_v4()),
            Protocol::Http,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(CountingHandle(uncommitted.clone())),
            },
        )
        .await;

        // Nothing ended: nothing closes
        assert!(
            State::close_local_sessions_ended_in_db(&state)
                .await
                .unwrap()
                .is_empty()
        );

        // What the reaper of another node does to the first session's row
        SessionsFilter::Sessions { ids: vec![first.1] }
            .revoke(&db)
            .await
            .unwrap();

        let closed = State::close_local_sessions_ended_in_db(&state)
            .await
            .unwrap();
        assert_eq!(closed, vec![first.1]);
        assert_eq!(first.2.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(second.2.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(uncommitted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
