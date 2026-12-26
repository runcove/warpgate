use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter};
use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{AuthState, CredentialKind, CredentialPolicy};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{
    GlobalParams, PostQuantumPolicy, PostQuantumService, Protocol, Secret, User, UserId,
    UserSessionId, WarpgateConfig, WarpgateError,
};
use warpgate_db_entities::Parameters::MfaEnforcement;
use warpgate_db_entities::{
    OtpCredential, Parameters, PendingSessionClose, SsoCredential, TargetSession, Ticket,
    TicketRequest, UserSession, begin_write,
};
use warpgate_tls::{HandshakeFuture, TlsCryptoLevel};

use crate::auth_state_store::ApprovalRequestSink;
use crate::cluster::{Cluster, ClusterNotification, REAP_INTERVAL, db_task_interval};
use crate::db::connect_to_db_and_migrate;
use crate::helpers::i64_seconds_to_duration;
use crate::live_streams::LiveStreams;
use crate::login_protection::LoginProtectionService;
use crate::rate_limiting::RateLimiterRegistry;
use crate::recordings::SessionRecordings;
use crate::resources::AdmittedSessions;
use crate::viewer_slots::ViewerSlots;
use crate::{
    AuthStateStore, CachedParameter, ConfigProvider, ConfigProviderEnum, DatabaseConfigProvider,
    ListenerStatusRegistry, PendingCloses, SecretBackendRegistry, SessionsFilter, State,
    check_ip_allowed,
};

#[derive(Clone)]
pub struct Services {
    pub db: DatabaseConnection,
    pub recordings: Arc<SessionRecordings>,
    pub config: Arc<Mutex<WarpgateConfig>>,
    pub cluster: Arc<Cluster>,
    pub state: Arc<Mutex<State>>,
    pub config_provider: Arc<ConfigProviderEnum>,
    pub auth_state_store: Arc<Mutex<AuthStateStore>>,
    pub admin_token: Arc<Option<Secret<String>>>,
    pub rate_limiter_registry: Arc<Mutex<RateLimiterRegistry>>,
    pub login_protection: Arc<LoginProtectionService>,
    pub global_params: Arc<GlobalParams>,
    pub listener_status: ListenerStatusRegistry,
    pub secret_backends: Arc<SecretBackendRegistry>,
    /// Public only with the `test-support` feature, so another crate's tests can
    /// build `Services`; otherwise it stays inside this crate.
    #[cfg(feature = "test-support")]
    pub post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
    #[cfg(not(feature = "test-support"))]
    pub(crate) post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
    /// Session closes that failed after a delete committed, retried by the
    /// ticket expiry sweep (see [`crate::pending_closes`]).
    pub pending_closes: PendingCloses,
    /// This node's live proxied HTTP requests, so an access change can end
    /// them ([`Services::close_sessions_no_longer_authorised`]).
    pub live_streams: LiveStreams,
    /// Who holds the one viewer slot of each `single_websocket` target on this
    /// node.
    pub viewer_slots: ViewerSlots,
}

/// How often a node picks up self approvals decided elsewhere. One query per
/// node, so the interval is set by how long a user should wait after clicking.
const APPROVAL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Session changes arrive in bursts (a scan opening connections, a mass
/// close); everything within this window becomes one cluster notification.
const SESSION_CHANGE_COALESCE_WINDOW: Duration = Duration::from_millis(100);

pub const TICKET_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

impl Services {
    pub async fn close_sessions(&self, scope: SessionsFilter) -> Result<(), WarpgateError> {
        scope.revoke(&self.db).await?;
        self.close_everywhere(&scope).await;
        Ok(())
    }

    /// Closes the live handles of already-ended sessions on every node.
    async fn close_everywhere(&self, scope: &SessionsFilter) {
        State::close_local_sessions(&self.state, scope).await;
        self.cluster.close_sessions_on_peers(scope).await;
    }

    /// Joins the cluster and starts the reaper.
    pub async fn start_cluster(&self) -> Result<(), WarpgateError> {
        self.cluster.start().await?;
        let services = self.clone();
        tokio::spawn(async move {
            let mut interval = db_task_interval(REAP_INTERVAL);
            loop {
                interval.tick().await;
                // A node whose own heartbeat is broken or too new cannot tell
                // a dead peer from one that has not had the chance to write
                // its row yet (for example after a database outage that hit
                // every node).
                if !services.cluster.may_reap() {
                    continue;
                }
                match crate::cluster::reap(&services.db).await {
                    Ok(ids) if !ids.is_empty() => {
                        services
                            .close_everywhere(&SessionsFilter::Sessions { ids })
                            .await;
                    }
                    Ok(_) => {}
                    Err(error) => warn!(%error, "Node reaper failed"),
                }
            }
        });
        Ok(())
    }

    /// Closes the sessions a ticket admitted, after the change that ended
    /// their admission committed (a deleted ticket, target or user). The
    /// change cannot be undone, so a close that fails is queued and retried by
    /// the expiry sweep rather than reported: the sessions would otherwise
    /// stay open, because nothing else can find them (the ticket row is gone).
    pub async fn close_admitted_sessions(
        &self,
        sessions: AdmittedSessions,
    ) -> Result<(), WarpgateError> {
        if sessions.0.is_empty() {
            return Ok(());
        }
        let ids = sessions.0;
        match self
            .close_sessions(SessionsFilter::Sessions { ids: ids.clone() })
            .await
        {
            Ok(()) => self.forget_persisted_closes(&ids).await,
            Err(error) => {
                warn!(%error, sessions = ids.len(), "Could not close sessions after their admission was deleted; retrying on the next sweep");
                self.pending_closes.push(ids);
            }
        }
        Ok(())
    }

    pub async fn delete_ticket_closing_sessions(
        &self,
        ticket_id: Uuid,
    ) -> Result<(), WarpgateError> {
        let txn = begin_write(&self.db).await?;
        // Locked first: a session being registered under this ticket either
        // committed before this point, so it is collected below, or finds the
        // ticket gone and is refused.
        Ticket::lock_for_update(&txn, ticket_id).await?;
        let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
            &txn,
            Ticket::Column::Id.eq(ticket_id),
        )
        .await?;
        // Recorded with the delete: if the node stops before the close below
        // succeeds, the sweep after the restart still finds these sessions.
        PendingSessionClose::mark(&txn, &admitted).await?;
        TicketRequest::Entity::delete_many()
            .filter(TicketRequest::Column::TicketId.eq(Some(ticket_id)))
            .exec(&txn)
            .await?;
        Ticket::Entity::delete_by_id(ticket_id).exec(&txn).await?;
        txn.commit().await?;

        self.close_admitted_sessions(AdmittedSessions(admitted))
            .await
    }

    pub async fn close_sessions_of_expired_tickets(&self) -> Result<(), WarpgateError> {
        let ids = TargetSession::open_user_sessions_admitted_by_tickets(
            &self.db,
            Ticket::Column::Expiry.lt(OffsetDateTime::now_utc()),
        )
        .await?;
        self.close_admitted_sessions(AdmittedSessions(ids)).await
    }

    pub async fn new(
        config: WarpgateConfig,
        admin_token: Option<String>,
        params: GlobalParams,
    ) -> Result<Self> {
        let db = connect_to_db_and_migrate(&config, &params).await?;
        let cluster = Arc::new(Cluster::new(db.clone(), config.store.http.listen.port()).await?);
        let recordings = Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id));

        let config = Arc::new(Mutex::new(config));

        let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |db| {
            Box::pin(Parameters::Entity::post_quantum_policy(db))
        }));
        let config_provider =
            Arc::new(DatabaseConfigProvider::new(&db, post_quantum_policy.clone()).into());

        let login_protection = Arc::new(LoginProtectionService::new(db.clone()).await?);

        let auth_state_store = Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster: cluster.clone(),
        })));

        tokio::spawn({
            let auth_state_store = auth_state_store.clone();
            let db = db.clone();
            async move {
                loop {
                    auth_state_store.lock().await.vacuum();
                    // Approval requests are normally deleted by their resolver
                    // or their waiter; rows whose owning node died are aged out
                    // here.
                    if let Err(error) = crate::approvals::reap_stale(&db).await {
                        warn!("Failed to reap stale session approval requests: {error}");
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
        });

        let rate_limiter_registry = RateLimiterRegistry::new(db.clone());
        rate_limiter_registry.refresh().await?;
        let rate_limiter_registry = Arc::new(Mutex::new(rate_limiter_registry));

        // Opt-in usage analytics reporter. Always spawned; it re-reads consent
        // from the DB on every run and reports nothing unless enabled.
        crate::analytics::start(db.clone());

        // Background cleanup task — always started; cleanup_expired() skips
        // work (and logs its own summary) when there is something to do, and
        // re-reads the enabled flag from the DB on each run.
        {
            let login_protection = login_protection.clone();
            tokio::spawn(async move {
                let mut interval = db_task_interval(Duration::from_secs(3600));
                loop {
                    interval.tick().await;
                    if let Err(e) = login_protection.cleanup_expired().await {
                        warn!("Login protection cleanup failed: {e}");
                    }
                }
            });
        }

        let secret_backends = Arc::new(SecretBackendRegistry::new(db.clone()));

        let services = Self {
            db: db.clone(),
            recordings,
            config: config.clone(),
            state: State::new(
                &db,
                &rate_limiter_registry,
                cluster.node_id,
                post_quantum_policy.clone(),
            ),
            cluster,
            rate_limiter_registry,
            config_provider,
            auth_state_store,
            admin_token: Arc::new(admin_token.map(Secret::new)),
            login_protection,
            global_params: Arc::new(params),
            listener_status: Arc::default(),
            secret_backends,
            post_quantum_policy,
            pending_closes: PendingCloses::default(),
            live_streams: LiveStreams::default(),
            viewer_slots: ViewerSlots::default(),
        };

        {
            let mut rx = services.state.lock().await.subscribe();
            let cluster = services.cluster.clone();
            tokio::spawn(async move {
                // A missed burst still means "changed" - one notification covers it
                while let Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) = rx.recv().await {
                    tokio::time::sleep(SESSION_CHANGE_COALESCE_WINDOW).await;
                    while !matches!(
                        rx.try_recv(),
                        Err(broadcast::error::TryRecvError::Empty
                            | broadcast::error::TryRecvError::Closed)
                    ) {}
                    cluster.notify_global(ClusterNotification::SessionsChanged);
                }
            });
        }

        {
            let services = services.clone();
            tokio::spawn(async move {
                let mut interval = db_task_interval(TICKET_EXPIRY_SWEEP_INTERVAL);
                // Role assignments that expired after this point are new to
                // the next sweep; to the first one, every expired one is.
                let mut role_expiry_swept_until = None;
                loop {
                    interval.tick().await;
                    if let Err(error) = services.close_sessions_of_expired_tickets().await {
                        warn!("Failed to close sessions of expired tickets: {error}");
                    }
                    let now = OffsetDateTime::now_utc();
                    match services
                        .close_sessions_without_role_access(role_expiry_swept_until, now)
                        .await
                    {
                        Ok(()) => role_expiry_swept_until = Some(now),
                        Err(error) => {
                            warn!("Failed to close sessions without role access: {error}");
                        }
                    }
                    services.retry_pending_closes().await;
                }
            });
        }

        // Live proxied requests are re-checked when any node reports an access
        // change, and on every sweep: a role assignment that expires reports
        // nothing, and a notification can be missed. A task of its own, so that
        // slow lookups do not hold up the sweep above.
        {
            let services = services.clone();
            let mut notifications = services.cluster.subscribe();
            tokio::spawn(async move {
                let mut interval = db_task_interval(TICKET_EXPIRY_SWEEP_INTERVAL);
                loop {
                    tokio::select! {
                        _ = interval.tick() => {}
                        msg = notifications.recv() => match msg {
                            Ok(ClusterNotification::LiveStreamsReauthorize)
                            | Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Ok(_) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    services.reauthorize_live_streams().await;
                }
            });
        }

        // Close live sessions whose row another node's reaper ended while this
        // node was cut off from the database (see
        // `State::close_local_sessions_ended_in_db`), on the reaper's cadence.
        {
            let state = services.state.clone();
            tokio::spawn(async move {
                let mut interval = db_task_interval(REAP_INTERVAL);
                loop {
                    interval.tick().await;
                    if let Err(error) = State::close_local_sessions_ended_in_db(&state).await {
                        warn!(%error, "Could not reconcile live sessions with the database");
                    }
                }
            });
        }

        // Asynchronously detect user approvals received by other nodes
        // and apply them to our AuthStates
        {
            let services = services.clone();
            tokio::spawn(async move {
                let mut interval = db_task_interval(APPROVAL_SWEEP_INTERVAL);
                loop {
                    interval.tick().await;
                    if let Err(error) = services.apply_decided_user_approvals().await {
                        warn!("Failed to apply resolved session approvals: {error}");
                    }
                }
            });
        }

        Ok(services)
    }

    /// The policy in force on this node. It is re-read from the database
    /// every few seconds, which applies a change on every node without a
    /// restart
    pub async fn post_quantum_policy(&self) -> Result<PostQuantumPolicy, WarpgateError> {
        self.post_quantum_policy.get().await
    }

    pub async fn service_crypto_level(
        &self,
        service: PostQuantumService,
    ) -> Result<TlsCryptoLevel, WarpgateError> {
        Ok(self.post_quantum_policy().await?.service_level(service))
    }

    /// A predicate for `protocol`'s listener. It is true while clients
    /// without a post-quantum key exchange must be refused, and an error
    /// while the policy is unknown. The listener evaluates it per connection
    pub fn post_quantum_required_for_clients(
        &self,
        protocol: Protocol,
    ) -> impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static {
        let policy = self.post_quantum_policy.clone();
        move || {
            let policy = policy.clone();
            Box::pin(async move {
                let policy = policy.get().await.map_err(std::io::Error::other)?;
                Ok(policy.clients.contains(protocol))
            })
        }
    }

    pub async fn admin_approval_timeout(&self) -> Result<Duration, WarpgateError> {
        crate::approvals::admin_approval_timeout(&self.db).await
    }

    pub async fn admin_approval_grace_period(&self) -> Result<Option<Duration>, WarpgateError> {
        Ok(Parameters::Entity::get(&self.db)
            .await?
            .admin_approval_grace_period_seconds
            .and_then(i64_seconds_to_duration))
    }

    /// Resolves the user/policy (without the store lock) and inserts a new
    /// [`AuthState`] under a brief store lock. This is the only sanctioned way
    /// to create an auth state, so the "no DB I/O while holding the store lock"
    /// invariant is enforced structurally rather than by convention.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_auth_state(
        &self,
        session_id: &UserSessionId,
        username: &str,
        protocol: Protocol,
        target_name: &str,
        supported_credential_types: &[CredentialKind],
        remote_ip: Option<IpAddr>,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        let (user, policy) = AuthStateStore::resolve_user_and_policy(
            &self.config_provider,
            &self.login_protection,
            username,
            protocol,
            supported_credential_types,
            remote_ip,
            rate_limit_credential_type,
        )
        .await?;
        self.store_auth_state(session_id, &user, policy, protocol, target_name, remote_ip)
            .await
    }

    /// As [`Self::create_auth_state`], for an account another credential
    /// already proved: nothing is looked up by name, so it works for an
    /// account whose name fits several too.
    pub async fn create_auth_state_for_user(
        &self,
        session_id: &UserSessionId,
        user: &User,
        protocol: Protocol,
        target_name: &str,
        supported_credential_types: &[CredentialKind],
        remote_ip: Option<IpAddr>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        self.login_protection
            .ensure_account_allowed(remote_ip, user.id)
            .await?;
        check_ip_allowed(user.allowed_ip_ranges.as_ref(), remote_ip, &user.username)?;
        let policy = self
            .config_provider
            .get_credential_policy(user.id, supported_credential_types)
            .await?
            .ok_or_else(|| WarpgateError::UserNotFound(user.username.clone()))?;
        self.store_auth_state(session_id, user, policy, protocol, target_name, remote_ip)
            .await
    }

    async fn store_auth_state(
        &self,
        session_id: &UserSessionId,
        user: &User,
        policy: Box<dyn CredentialPolicy + Sync + Send>,
        protocol: Protocol,
        target_name: &str,
        remote_ip: Option<IpAddr>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        // Link user session to this node which is gonna hold the auth state
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::AuthStateNodeId,
                Expr::value(self.cluster.node_id),
            )
            .filter(UserSession::Column::Id.eq(*session_id))
            .exec(&self.db)
            .await?;

        let pre_auth = self.pre_auth(session_id).await;

        Ok(self.auth_state_store.lock().await.create(
            session_id,
            user,
            protocol,
            target_name,
            policy,
            remote_ip,
            pre_auth,
        ))
    }

    /// Ends the unauthenticated phase of the session's connection. For a
    /// protocol that has a finished login before the session gets its user.
    /// Idempotent
    pub async fn login_finished(&self, session_id: &UserSessionId) {
        if let Some(pre_auth) = self.pre_auth(session_id).await {
            pre_auth.login_finished();
        }
    }

    /// The unauthenticated phase of a local connection-bound session
    pub(crate) async fn pre_auth(&self, session_id: &UserSessionId) -> Option<PreAuth> {
        let session = self
            .state
            .lock()
            .await
            .user_sessions
            .get(session_id)
            .cloned()?;
        session.lock().await.pre_auth().cloned()
    }

    async fn user_has_sso_credential(&self, user_id: UserId) -> Result<bool, WarpgateError> {
        Ok(SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?
            > 0)
    }

    async fn user_has_otp_credential(&self, user_id: UserId) -> Result<bool, WarpgateError> {
        Ok(OtpCredential::Entity::find()
            .filter(OtpCredential::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?
            > 0)
    }

    /// User's SSO credential can override MFA enforcement if configured
    pub async fn effective_mfa_enforcement(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
    ) -> Result<MfaEnforcement, WarpgateError> {
        let has_sso = self.user_has_sso_credential(user_id).await?;
        Ok(parameters.effective_mfa_enforcement_for_user(has_sso))
    }

    pub async fn mfa_required_factor(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
        protocol: Protocol,
    ) -> Result<Option<CredentialKind>, WarpgateError> {
        if parameters.mfa_enforcement == MfaEnforcement::Off {
            // quick exit without querying for creds
            return Ok(None);
        }
        let has_sso = self.user_has_sso_credential(user_id).await?;
        let has_totp = self.user_has_otp_credential(user_id).await?;
        Ok(parameters.mfa_required_factor(protocol, has_sso, has_totp))
    }

    pub async fn mfa_setup_required(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
    ) -> Result<bool, WarpgateError> {
        if self.effective_mfa_enforcement(parameters, user_id).await? == MfaEnforcement::Off {
            return Ok(false);
        }
        Ok(!self.user_has_otp_credential(user_id).await?)
    }

    /// Configured web-approval caching window, or `None` if caching is disabled.
    pub async fn web_approval_grace_period(&self) -> Result<Option<Duration>, WarpgateError> {
        crate::approvals::web_approval_grace_period(&self.db).await
    }

    /// If a matching web approval is still within the grace period, satisfies the
    /// pending `WebUserApproval` requirement and logs an audit event.
    pub async fn try_web_approval_bypass(
        &self,
        state_arc: &Arc<Mutex<AuthState>>,
    ) -> Result<bool, WarpgateError> {
        crate::approvals::try_web_approval_bypass(&self.db, &self.cluster, state_arc).await
    }
}
