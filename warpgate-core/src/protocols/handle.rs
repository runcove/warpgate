use std::net::IpAddr;
use std::sync::Arc;

use sea_orm::{ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tracing::{Instrument, info_span, warn};
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    FromTargetOptions, NodeId, PostQuantumPolicy, Protocol, Target, TargetId, TargetOptionsVariant,
    TargetSessionId, UserSessionId, WarpgateError,
};
use warpgate_db_entities::TargetSession::TargetSessionOpenOutcome;
use warpgate_db_entities::{Target as TargetRow, TargetSession, UserSession};

use crate::logging::AuditEvent;
use crate::rate_limiting::{RateLimiterRegistry, stack_rate_limiters};
use crate::{
    ApprovedTarget, CachedParameter, State, TargetAuthorization, UserSessionState,
    sign_in_still_admitted, target_shared_publicly,
};

pub trait SessionHandle {
    fn close(&mut self);

    /// Closes the session because what it was signed in with has ended: the
    /// browser session it was opened from, or all sessions of its user.
    fn login_ended(&mut self) {
        self.close();
    }
}

// Deliberately not Clone: `Drop` tears the session down, so a second copy
// would end the session while the first is still proxying. Share via the
// surrounding `Arc<Mutex<..>>` instead.
pub struct WarpgateServerHandle {
    user_session_id: UserSessionId,
    db: DatabaseConnection,
    state: Arc<Mutex<State>>,
    user_session_state: Arc<Mutex<UserSessionState>>,
    rate_limiters_registry: Arc<Mutex<RateLimiterRegistry>>,
    protocol: Protocol,
    /// is this session's lifetime bound to this node?
    /// Often no for HTTP (cookie session), otherwise yes
    node_owned: bool,
    node_id: NodeId,
    provisional: bool,
    post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
}

impl WarpgateServerHandle {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        user_session_id: UserSessionId,
        db: DatabaseConnection,
        state: Arc<Mutex<State>>,
        user_session_state: Arc<Mutex<UserSessionState>>,
        rate_limiters_registry: Arc<Mutex<RateLimiterRegistry>>,
        protocol: Protocol,
        node_owned: bool,
        node_id: NodeId,
        post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
    ) -> Self {
        Self {
            user_session_id,
            db,
            state,
            user_session_state,
            rate_limiters_registry,
            protocol,
            node_owned,
            node_id,
            provisional: false,
            post_quantum_policy,
        }
    }

    pub const fn user_session_id(&self) -> UserSessionId {
        self.user_session_id
    }

    /// Marks a session that was registered before its authentication finished
    /// (so that it is addressable across the cluster while a web approval is
    /// pending). Dropping the handle while still provisional deletes the
    /// session instead of ending it, so an attempt that never became a session
    /// leaves nothing behind.
    pub const fn mark_provisional(&mut self) {
        self.provisional = true;
    }

    /// Turns a provisional session into a real one.
    pub const fn confirm(&mut self) {
        self.provisional = false;
    }

    pub const fn user_session_state(&self) -> &Arc<Mutex<UserSessionState>> {
        &self.user_session_state
    }

    /// Attributes the session to the user whose sign-in completed, judged
    /// from the address the session was opened from.
    pub async fn set_user_info(&self, user_info: AuthStateUserInfo) -> Result<(), WarpgateError> {
        self.set_user_info_from(user_info, None).await
    }

    /// As [`Self::set_user_info`], judged from `remote_ip` when it is known:
    /// a web sign-in completes on a later request than the one that opened
    /// the browser session, possibly from another address.
    pub async fn set_user_info_from(
        &self,
        user_info: AuthStateUserInfo,
        remote_ip: Option<IpAddr>,
    ) -> Result<(), WarpgateError> {
        {
            // Kubernetes reuses one session handle for many concurrent requests, so
            // most calls are no-ops, and the lock must span the no-op check and the
            // commit to keep the DB and in-memory state consistent.
            let mut state = self.user_session_state.lock().await;
            self.set_user_info_in(&mut state, user_info, remote_ip, false)
                .await?;
        }

        self.update_rate_limiters().await
    }

    /// The point a sign-in becomes a session of the user. It is refused,
    /// with [`WarpgateError::UserNoLongerAdmitted`], unless the user still
    /// exists under the same name and their allowed IP ranges, as stored now,
    /// admit the address ([`sign_in_still_admitted`]). The name was read and
    /// the ranges were checked when the sign-in started, and both can change
    /// before it completes.
    ///
    /// The row is attributed first and the user read after, both under the
    /// session's state lock. A change of the user that commits before the
    /// read is seen by it. One that commits later also committed after the
    /// attribution, so its close of the user's sessions finds this one, by
    /// its row and by the identity set below. Reading first would leave a gap
    /// in which such a close finds nothing.
    ///
    /// A refused sign-in leaves the in-memory identity unset, so a retry is
    /// judged again, and the row attributed, so a close of the user's
    /// sessions still finds it. The caller ends or discards the session.
    ///
    /// `public_visitor` is set only for the anonymous visitor of a target that
    /// is public now. It names no user (the nil user id, which no sign-in
    /// produces), so there is none to read. For any other identity it is
    /// ignored.
    async fn set_user_info_in(
        &self,
        state: &mut UserSessionState,
        user_info: AuthStateUserInfo,
        remote_ip: Option<IpAddr>,
        public_visitor: bool,
    ) -> Result<(), WarpgateError> {
        use sea_orm::ActiveValue::Set;

        if state.user_info.as_ref() == Some(&user_info) {
            return Ok(());
        }

        // The row itself carries the invariant: a node that adopted this
        // session has no in-memory identity to compare against, so an
        // unguarded write would let a login on someone else's still-valid
        // cookie re-attribute their sessions and audit history.
        let result = UserSession::Entity::update_many()
            .set(UserSession::ActiveModel {
                username: Set(Some(user_info.username.clone())),
                user_id: Set(Some(user_info.id)),
                ..Default::default()
            })
            .filter(UserSession::Column::Id.eq(self.user_session_id))
            .filter(
                Condition::any()
                    .add(UserSession::Column::UserId.is_null())
                    .add(UserSession::Column::UserId.eq(user_info.id)),
            )
            .exec(&self.db)
            .await?;
        if result.rows_affected == 0 {
            return Err(WarpgateError::UserSessionAlreadyAttributed);
        }

        let remote_ip = remote_ip.or_else(|| state.remote_address.map(|address| address.ip()));
        let names_no_user = public_visitor && user_info.id.0.is_nil();
        if !names_no_user && !sign_in_still_admitted(&self.db, &user_info, remote_ip).await? {
            warn!(
                session=%self.user_session_id,
                user_id=%user_info.id,
                "Sign-in refused at completion: the user is gone or renamed, or the address is outside their allowed ranges"
            );
            return Err(WarpgateError::UserNoLongerAdmitted);
        }

        // Only a finished login gives a session an identity, so this is where
        // the connection stops counting as unauthenticated
        if let Some(pre_auth) = state.pre_auth() {
            pre_auth.login_finished();
        }

        state.user_info = Some(user_info);
        state.emit_change();
        Ok(())
    }

    pub async fn start_target_session<O: FromTargetOptions>(
        &self,
        authorization: TargetAuthorization<O>,
    ) -> Result<TargetSessionStart<O>, WarpgateError> {
        self.stamp_target_session_identity(&authorization).await?;

        if self.needs_target_approval(authorization.target()).await? {
            return Ok(TargetSessionStart::NeedsApproval(authorization));
        }

        Ok(TargetSessionStart::Started(
            self.admit(ApprovedTarget::new(authorization)).await?,
        ))
    }

    /// Register the target session in the DB and issue an ID
    pub async fn register_approved_target_session<O: FromTargetOptions>(
        &self,
        approved: ApprovedTarget<O>,
    ) -> Result<AdmittedTarget<O>, WarpgateError> {
        self.stamp_target_session_identity(&approved).await?;
        self.admit(approved).await
    }

    /// The target was resolved earlier, possibly before a wait for approval.
    /// The post-quantum policy may have changed since, and is applied here.
    /// So may the ticket or the role that granted the target: those are checked
    /// again inside the transaction that records the session
    /// ([`TargetSession::open_or_lookup`]), so a change can't slip in between
    async fn admit<O: FromTargetOptions>(
        &self,
        approved: ApprovedTarget<O>,
    ) -> Result<AdmittedTarget<O>, WarpgateError> {
        let approved = approved.for_connection(&self.post_quantum_policy.get().await?)?;
        let id = self.open_target_session_row(&approved).await?;
        Ok(AdmittedTarget { id, approved })
    }

    async fn stamp_target_session_identity<O>(
        &self,
        authorization: &TargetAuthorization<O>,
    ) -> Result<(), WarpgateError> {
        if authorization.protocol() != self.protocol {
            return Err(WarpgateError::InconsistentState(
                "target authorization protocol does not match the user session".into(),
            ));
        }

        // Judged for each target session, not only the one that attributes the
        // browser session: that one may have been to another target.
        let public_visitor = authorization.user_info().id.0.is_nil();
        if public_visitor
            && !self
                .admits_public_visitors(authorization.target().id)
                .await?
        {
            warn!(
                session=%self.user_session_id,
                target_id=%authorization.target().id,
                "Session refused: an anonymous visitor may only reach a public web target"
            );
            return Err(WarpgateError::UserNoLongerAdmitted);
        }

        {
            let mut parent = self.user_session_state.lock().await;
            if parent.user_info.is_none() {
                self.set_user_info_in(
                    &mut parent,
                    authorization.user_info().clone(),
                    None,
                    public_visitor,
                )
                .await?;
            } else if parent.user_info.as_ref() != Some(authorization.user_info()) {
                return Err(WarpgateError::InconsistentState(
                    "target authorization user does not match the user session".into(),
                ));
            }
            parent.target = Some(authorization.target().clone());
        }
        self.update_rate_limiters().await
    }

    /// Whether an anonymous visitor may reach `target_id` over this session:
    /// a web session, to a target that is public as stored now. The target the
    /// caller holds may have been read earlier. Nothing later checks this
    /// again for the row ([`TargetSession::open_or_lookup`] re-checks tickets
    /// and roles only).
    async fn admits_public_visitors(&self, target_id: TargetId) -> Result<bool, WarpgateError> {
        if self.protocol != Protocol::Http {
            return Ok(false);
        }
        let Some(row) = TargetRow::Entity::find_by_id(target_id)
            .one(&self.db)
            .await?
        else {
            return Ok(false);
        };
        Ok(target_shared_publicly(&Target::try_from(row)?))
    }

    async fn open_target_session_row<O>(
        &self,
        authorization: &TargetAuthorization<O>,
    ) -> Result<TargetSessionId, WarpgateError> {
        let target = authorization.target();
        let outcome = TargetSession::open_or_lookup(
            &self.db,
            TargetSessionId(Uuid::new_v4()),
            self.user_session_id,
            target,
            self.node_owned.then_some(self.node_id),
            authorization.ticket_id(),
            authorization.role_access_of(),
        )
        .await
        .inspect_err(|error| {
            if matches!(
                error,
                WarpgateError::InvalidTicket(_)
                    | WarpgateError::TicketExpired(_)
                    | WarpgateError::InvalidTarget
            ) {
                warn!(
                    %error,
                    user_id = %authorization.user_info().id,
                    target_id = %target.id,
                    "Session refused: its ticket or role no longer grants the target"
                );
            }
        })?;

        let target_session = match outcome {
            TargetSessionOpenOutcome::Created(model) => {
                let user_info = authorization.user_info();
                AuditEvent::TargetSessionStarted {
                    session_id: model.id.0,
                    target_id: target.id,
                    target_name: target.name.clone(),
                    user_id: user_info.id,
                    username: user_info.username.clone(),
                }
                .emit();
                self.user_session_state.lock().await.emit_change();

                model
            }
            TargetSessionOpenOutcome::AlreadyExists(model) => model,
        };
        Ok(target_session.id)
    }

    async fn needs_target_approval(&self, target: &Target) -> Result<bool, WarpgateError> {
        if !target.require_approval {
            return Ok(false);
        }
        // skip the check if there is already a matching open target session in this user session
        Ok(!TargetSession::is_open(&self.db, self.user_session_id, target.id).await?)
    }

    /// Wraps a client stream, adding rate limiters. Wrapping happens at connection time
    /// and the limiters are swapped out later. See [State::register_user_session_with_stream]
    pub(crate) async fn wrap_stream<S>(
        &self,
        stream: S,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + use<S>, WarpgateError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (stream, handle) = stack_rate_limiters(stream);
        let mut state = self.user_session_state.lock().await;
        self.rate_limiters_registry
            .lock()
            .await
            .update_user_rate_limiter(state.user_info.as_ref(), &handle)
            .await?;
        state.rate_limiter_handles.push(handle);
        Ok(stream)
    }

    async fn update_rate_limiters(&self) -> Result<(), WarpgateError> {
        let mut state = self.user_session_state.lock().await;
        let mut registry = self.rate_limiters_registry.lock().await;
        registry.update_session_rate_limiters(&mut state).await?;
        Ok(())
    }
}

/// Wehther a session can be started without approval or not
pub enum TargetSessionStart<O> {
    Started(AdmittedTarget<O>),
    // returns TargetAuthorization back -> proceed to Services::require_admin_approval/poll_admin_approval -> register_approved_target_session
    NeedsApproval(TargetAuthorization<O>),
}

/// An admitted target session = approved session + its DB ID
pub struct AdmittedTarget<O = warpgate_common::TargetOptions> {
    id: TargetSessionId,
    approved: ApprovedTarget<O>,
}

impl<O> AdmittedTarget<O> {
    pub const fn id(&self) -> TargetSessionId {
        self.id
    }

    pub fn into_approved(self) -> ApprovedTarget<O> {
        self.approved
    }
}

impl AdmittedTarget {
    pub fn narrow<O: TargetOptionsVariant>(self) -> Result<AdmittedTarget<O>, WarpgateError> {
        Ok(AdmittedTarget {
            id: self.id,
            approved: self.approved.narrow()?,
        })
    }
}

impl<O> std::ops::Deref for AdmittedTarget<O> {
    type Target = ApprovedTarget<O>;

    fn deref(&self) -> &Self::Target {
        &self.approved
    }
}

#[cfg(test)]
impl<O> TargetSessionStart<O> {
    /// For tests that set up an ungated target and only care about the row.
    ///
    /// Deliberately test-only: in production every caller answers
    /// `NeedsApproval` by holding the connection at the gate, and a shorthand
    /// for turning it into an error is a shorthand for skipping the gate.
    pub(crate) fn started(self) -> AdmittedTarget<O> {
        match self {
            Self::Started(started) => started,
            Self::NeedsApproval(_) => panic!("the test target should not require approval"),
        }
    }
}

impl Drop for WarpgateServerHandle {
    fn drop(&mut self) {
        let id = self.user_session_id;
        let state = self.state.clone();
        let user_session_state = self.user_session_state.clone();
        let provisional = self.provisional;
        let protocol = self.protocol;

        // Unowned sessions are managed by their backing (HTTP session store);
        // this handle is just a node-local view
        let end_user_session_on_drop = self.node_owned;
        tokio::spawn(async move {
            if provisional {
                State::discard_session(&state, id).await;
                return;
            }
            if !end_user_session_on_drop {
                state
                    .lock()
                    .await
                    .detach_user_session(id, &user_session_state);
                return;
            }
            // session ID from the span is needed for the audit log to get stored in the DB
            let username = user_session_state
                .lock()
                .await
                .user_info
                .as_ref()
                .map_or_else(String::new, |x| x.username.clone());
            let span = info_span!("Teardown", protocol=protocol.name(), session=%id, session_username=%username);
            State::remove_session(&state, id).instrument(span).await;
        });
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod sign_in_completion_tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database, IntoActiveModel};
    use warpgate_common::UserId;
    use warpgate_common::helpers::net::PreAuth;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::User;
    use warpgate_db_migrations::migrate_database;

    use super::*;
    use crate::{SessionsFilter, UserSessionStateInit};

    struct CountingHandle(Arc<AtomicUsize>);

    impl SessionHandle for CountingHandle {
        fn close(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    const INSIDE: &str = "10.1.2.3";
    const OUTSIDE: &str = "192.0.2.1";

    struct Fixture {
        db: DatabaseConnection,
        state: Arc<Mutex<State>>,
        user: AuthStateUserInfo,
    }

    async fn fixture_with(db: DatabaseConnection) -> Fixture {
        set_config_migration_values(ConfigMigrationValues::default());
        migrate_database(&db).await.unwrap();
        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let policy = Arc::new(CachedParameter::new(db.clone(), |_| {
            Box::pin(async { Ok(PostQuantumPolicy::default()) })
        }));
        let state = State::new(&db, &rate_limiters, NodeId(Uuid::new_v4()), policy);
        let user = AuthStateUserInfo {
            id: UserId(Uuid::new_v4()),
            username: "alice".into(),
        };
        User::ActiveModel {
            id: Set(user.id),
            username: Set(user.username.clone()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        Fixture { db, state, user }
    }

    async fn fixture() -> Fixture {
        fixture_with(Database::connect("sqlite::memory:").await.unwrap()).await
    }

    impl Fixture {
        /// A sign-in in progress from `ip`, registered as an SSH connection
        /// is: before its credentials are checked.
        async fn sign_in_from(
            &self,
            ip: &str,
        ) -> (Arc<Mutex<WarpgateServerHandle>>, Arc<AtomicUsize>) {
            self.session_from(ip, Protocol::Ssh).await
        }

        async fn session_from(
            &self,
            ip: &str,
            protocol: Protocol,
        ) -> (Arc<Mutex<WarpgateServerHandle>>, Arc<AtomicUsize>) {
            let closed = Arc::new(AtomicUsize::new(0));
            let handle = State::register_node_local_user_session(
                &self.state,
                protocol,
                UserSessionStateInit {
                    remote_address: Some(SocketAddr::new(ip.parse().unwrap(), 22)),
                    handle: Box::new(CountingHandle(closed.clone())),
                },
            )
            .await
            .unwrap();
            (handle, closed)
        }

        async fn set_ranges(&self, ranges: serde_json::Value) {
            let mut user = User::Entity::find_by_id(self.user.id)
                .one(&self.db)
                .await
                .unwrap()
                .unwrap()
                .into_active_model();
            user.allowed_ip_ranges = Set(ranges);
            user.update(&self.db).await.unwrap();
        }

        async fn row(&self, id: UserSessionId) -> UserSession::Model {
            UserSession::Entity::find_by_id(id)
                .one(&self.db)
                .await
                .unwrap()
                .unwrap()
        }
    }

    fn assert_refused(completed: &Result<(), WarpgateError>) {
        assert!(
            matches!(completed, Err(WarpgateError::UserNoLongerAdmitted)),
            "{completed:?}"
        );
    }

    /// The administrator narrows the ranges while the sign-in is in
    /// progress; completing it from an address now outside is refused.
    #[tokio::test]
    async fn a_sign_in_completing_outside_narrowed_ranges_is_refused() {
        let f = fixture().await;
        let (handle, _) = f.sign_in_from(OUTSIDE).await;
        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;

        let handle = handle.lock().await;
        assert_refused(&handle.set_user_info(f.user.clone()).await);
        assert!(handle.user_session_state().lock().await.user_info.is_none());
        // A retry is judged again, not taken for an already completed one.
        assert_refused(&handle.set_user_info(f.user.clone()).await);
    }

    /// The connection counts as unauthenticated until the sign-in is
    /// completed, and a refused one does not end that.
    #[tokio::test]
    async fn only_a_completed_sign_in_ends_the_pre_auth_phase() {
        let f = fixture().await;
        let pre_auth = PreAuth::for_test();
        let (handle, _stream) = State::register_user_session_with_stream(
            &f.state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: Some(SocketAddr::new(OUTSIDE.parse().unwrap(), 22)),
                handle: Box::new(CountingHandle(Arc::default())),
            },
            tokio::io::empty(),
            pre_auth.clone(),
        )
        .await
        .unwrap();
        let handle = handle.lock().await;

        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;
        assert_refused(&handle.set_user_info(f.user.clone()).await);
        assert!(!pre_auth.is_over());

        f.set_ranges(serde_json::Value::Null).await;
        handle.set_user_info(f.user.clone()).await.unwrap();
        assert!(pre_auth.is_over());
    }

    /// Narrowed ranges that still hold the address leave the sign-in alone.
    #[tokio::test]
    async fn a_sign_in_completing_inside_narrowed_ranges_is_admitted() {
        let f = fixture().await;
        let (handle, _) = f.sign_in_from(INSIDE).await;
        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;

        let handle = handle.lock().await;
        handle.set_user_info(f.user.clone()).await.unwrap();

        let row = f.row(handle.user_session_id()).await;
        assert_eq!(row.user_id, Some(f.user.id));
    }

    /// The user is deleted while the sign-in is in progress.
    #[tokio::test]
    async fn a_sign_in_of_a_deleted_user_is_refused() {
        let f = fixture().await;
        let (handle, _) = f.sign_in_from(INSIDE).await;
        User::Entity::delete_by_id(f.user.id)
            .exec(&f.db)
            .await
            .unwrap();

        assert_refused(&handle.lock().await.set_user_info(f.user.clone()).await);
    }

    /// The user is renamed while the sign-in is in progress, and another
    /// account takes the name. The sign-in completes for neither; one that
    /// starts after the rename does.
    #[tokio::test]
    async fn a_sign_in_of_a_renamed_user_is_refused() {
        let f = fixture().await;
        let (handle, _) = f.sign_in_from(INSIDE).await;
        let user = User::Entity::find_by_id(f.user.id)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        let mut next_holder = user.clone().into_active_model().reset_all();
        next_holder.id = Set(UserId(Uuid::new_v4()));
        let mut renamed = user.into_active_model();
        renamed.username = Set("alice2".into());
        renamed.update(&f.db).await.unwrap();
        next_holder.insert(&f.db).await.unwrap();

        let completed = handle.lock().await.set_user_info(f.user.clone()).await;
        assert!(
            matches!(completed, Err(WarpgateError::UserNoLongerAdmitted)),
            "{completed:?}"
        );

        let (handle, _) = f.sign_in_from(INSIDE).await;
        let started_after = AuthStateUserInfo {
            username: "alice2".into(),
            ..f.user.clone()
        };
        handle
            .lock()
            .await
            .set_user_info(started_after)
            .await
            .unwrap();
    }

    /// A web sign-in is judged by the address of the request that completes
    /// it, which can differ from the one the browser session was opened from.
    #[tokio::test]
    async fn a_web_sign_in_is_judged_by_the_completing_address() {
        let f = fixture().await;
        let (handle, _) = f.sign_in_from(INSIDE).await;
        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;

        let completed = handle
            .lock()
            .await
            .set_user_info_from(f.user.clone(), Some(OUTSIDE.parse().unwrap()))
            .await;

        assert_refused(&completed);
    }

    fn http_target(public: bool, require_approval: bool) -> Target {
        Target {
            id: TargetId(Uuid::new_v4()),
            name: "web".into(),
            description: String::new(),
            allow_roles: vec![],
            options: warpgate_common::TargetOptions::Http(warpgate_common::TargetHTTPOptions {
                url: "http://target".into(),
                tls: warpgate_common::Tls::default(),
                headers: Default::default(),
                external_host: None,
                single_websocket: false,
                path_allowlist: None,
                websocket_paths: None,
                signed_statement: false,
                sign_out_return: None,
                public,
                unix_socket: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval,
            ticket_max_uses: None,
            provider: None,
        }
    }

    /// The database protocols, RDP, VNC and ticket sessions are attributed
    /// when their target session starts; that is judged the same way.
    #[tokio::test]
    async fn a_target_session_attributing_its_parent_is_judged_too() {
        let f = fixture().await;
        let (handle, _) = f.sign_in_from(OUTSIDE).await;
        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;
        let target = http_target(false, false);

        let started = handle
            .lock()
            .await
            .start_target_session(TargetAuthorization::new(
                f.user.clone(),
                target,
                Protocol::Ssh,
                None,
            ))
            .await;

        assert_refused(&started.map(|_| ()));
    }

    /// The attribution is written before the user is read, so a change of
    /// the user that commits after that read also commits after the
    /// attribution, and its close of the user's sessions finds this one.
    #[tokio::test]
    async fn the_attribution_is_written_before_the_user_is_read() {
        let mut db = Database::connect("sqlite::memory:").await.unwrap();
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = log.clone();
        db.set_metric_callback(move |info| sink.lock().unwrap().push(info.statement.sql.clone()));
        let f = fixture_with(db).await;
        let (handle, _) = f.sign_in_from(INSIDE).await;
        log.lock().unwrap().clear();

        handle
            .lock()
            .await
            .set_user_info(f.user.clone())
            .await
            .unwrap();

        let statements = log.lock().unwrap().clone();
        let attributed = statements
            .iter()
            .position(|s| s.starts_with(r#"UPDATE "user_sessions""#))
            .expect("the session is attributed");
        let read = statements
            .iter()
            .position(|s| s.starts_with("SELECT") && s.contains(r#"FROM "users""#))
            .expect("the user is read");
        assert!(attributed < read, "{statements:#?}");
    }

    /// A change committed after a sign-in completed still closes that
    /// session: the close finds it by its row and its live handle.
    #[tokio::test]
    async fn a_change_committing_after_the_check_closes_the_signed_in_session() {
        let f = fixture().await;
        let (handle, closed) = f.sign_in_from(OUTSIDE).await;
        handle
            .lock()
            .await
            .set_user_info(f.user.clone())
            .await
            .unwrap();
        let id = handle.lock().await.user_session_id();

        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;
        let sweep = SessionsFilter::User { user_id: f.user.id };
        sweep.revoke(&f.db).await.unwrap();
        State::close_local_sessions(&f.state, &sweep).await;

        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert!(f.row(id).await.ended.is_some());
    }

    impl Fixture {
        async fn store(&self, target: &Target) {
            TargetRow::ActiveModel {
                id: Set(target.id),
                name: Set(format!("target-{}", target.id)),
                description: Set(String::new()),
                kind: Set(TargetRow::TargetKind::Http),
                options: Set(serde_json::to_value(&target.options).unwrap()),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                require_approval: Set(target.require_approval),
                ..Default::default()
            }
            .insert(&self.db)
            .await
            .unwrap();
        }
    }

    /// Who an anonymous visitor of a public target is served as.
    fn public_visitor() -> AuthStateUserInfo {
        AuthStateUserInfo {
            id: UserId(Uuid::nil()),
            username: "<public>".into(),
        }
    }

    /// Starts a target session; whether it opened without waiting for approval.
    async fn start(
        handle: &Arc<Mutex<WarpgateServerHandle>>,
        user: AuthStateUserInfo,
        target: &Target,
        protocol: Protocol,
    ) -> Result<bool, WarpgateError> {
        handle
            .lock()
            .await
            .start_target_session(TargetAuthorization::new(
                user,
                target.clone(),
                protocol,
                None,
            ))
            .await
            .map(|started| matches!(started, TargetSessionStart::Started(_)))
    }

    /// There is no user to read: the session starts, under the nil id.
    #[tokio::test]
    async fn an_anonymous_visitor_of_a_public_target_is_admitted() {
        let f = fixture().await;
        let target = http_target(true, false);
        f.store(&target).await;
        let (handle, _) = f.session_from(OUTSIDE, Protocol::Http).await;
        let id = handle.lock().await.user_session_id();

        let started = start(&handle, public_visitor(), &target, Protocol::Http).await;

        assert!(started.unwrap());
        assert_eq!(f.row(id).await.user_id, Some(UserId(Uuid::nil())));
        assert!(TargetSession::is_open(&f.db, id, target.id).await.unwrap());
    }

    /// Refused before anything is recorded, in a browser session that already
    /// visited a public target as well.
    #[tokio::test]
    async fn the_anonymous_identity_is_refused_on_a_target_that_is_not_public() {
        let f = fixture().await;
        let public = http_target(true, false);
        f.store(&public).await;
        for refused in [http_target(false, false), http_target(true, true)] {
            f.store(&refused).await;
            let (handle, _) = f.session_from(INSIDE, Protocol::Http).await;
            let id = handle.lock().await.user_session_id();

            let started = start(&handle, public_visitor(), &refused, Protocol::Http).await;
            assert_refused(&started.map(|_| ()));
            assert_eq!(f.row(id).await.user_id, None);

            start(&handle, public_visitor(), &public, Protocol::Http)
                .await
                .unwrap();
            let started = start(&handle, public_visitor(), &refused, Protocol::Http).await;
            assert_refused(&started.map(|_| ()));
            assert!(!TargetSession::is_open(&f.db, id, refused.id).await.unwrap());
        }
    }

    /// The stored target decides, not the copy the request was routed with.
    #[tokio::test]
    async fn the_anonymous_identity_is_refused_once_the_target_is_not_public() {
        let f = fixture().await;
        let routed = http_target(true, false);
        let (handle, _) = f.session_from(INSIDE, Protocol::Http).await;

        // Deleted since.
        let started = start(&handle, public_visitor(), &routed, Protocol::Http).await;
        assert_refused(&started.map(|_| ()));

        // Made private since.
        let mut stored = http_target(false, false);
        stored.id = routed.id;
        f.store(&stored).await;
        let started = start(&handle, public_visitor(), &routed, Protocol::Http).await;
        assert_refused(&started.map(|_| ()));
    }

    /// Only a web session has anonymous visitors, and no sign-in completes as
    /// one.
    #[tokio::test]
    async fn the_anonymous_identity_is_refused_outside_the_public_bypass() {
        let f = fixture().await;
        let target = http_target(true, false);
        f.store(&target).await;

        let (ssh, _) = f.sign_in_from(INSIDE).await;
        let started = start(&ssh, public_visitor(), &target, Protocol::Ssh).await;
        assert_refused(&started.map(|_| ()));

        let (web, _) = f.session_from(INSIDE, Protocol::Http).await;
        assert_refused(&web.lock().await.set_user_info(public_visitor()).await);
    }

    /// A deleted user, or one outside their ranges, is refused on a public
    /// target too.
    #[tokio::test]
    async fn a_real_user_on_a_public_target_is_still_judged() {
        let f = fixture().await;
        let target = http_target(true, false);
        f.store(&target).await;
        f.set_ranges(serde_json::json!(["10.0.0.0/8"])).await;
        let (handle, _) = f.session_from(OUTSIDE, Protocol::Http).await;
        let started = start(&handle, f.user.clone(), &target, Protocol::Http).await;
        assert_refused(&started.map(|_| ()));

        User::Entity::delete_by_id(f.user.id)
            .exec(&f.db)
            .await
            .unwrap();
        let (handle, _) = f.session_from(INSIDE, Protocol::Http).await;
        let started = start(&handle, f.user.clone(), &target, Protocol::Http).await;
        assert_refused(&started.map(|_| ()));
    }
}
