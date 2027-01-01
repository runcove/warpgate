//! Ending what an access change no longer allows: sessions and live proxied
//! HTTP requests whose user may no longer reach their target.
//!
//! The change itself (a role revoked, a role or target deleted) has committed
//! by the time this runs, so nothing here is reported to whoever made it.
//! What fails is retried by the expiry sweep, which checks every open session
//! and live request on every node, whether or not it heard of the change.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;

use sea_orm::{
    ColumnTrait, Condition, EntityTrait, JoinType, QueryFilter, QuerySelect, RelationTrait,
};
use time::OffsetDateTime;
use tracing::{error, info, warn};
use warpgate_common::auth::{AuthCredential, AuthStateUserInfo};
use warpgate_common::{
    Protocol, Target, TargetId, TargetOptions, UserId, UserSessionId, WarpgateError,
};
use warpgate_db_entities::{
    Target as target, TargetSession, Ticket, User, UserRoleAssignment, UserSession,
};
use warpgate_sso::{SsoLoginResponse, SsoProviderConfig};

use crate::cluster::ClusterNotification;
use crate::live_streams::{LiveStreamKind, LiveStreamsQuery, host_binding};
use crate::resources::AdmittedSessions;
use crate::{ConfigProvider, Services};

/// Longest the re-check of live proxied requests waits on one access lookup.
/// A lookup that takes longer counts as a failed one (the request ends), so a
/// hung lookup cannot hold up the rest of the expiry sweep. It is above the
/// database's own waits (30 s for a busy lock or a pooled connection, see
/// `db`), so a lookup that is only slow under load returns its own answer
/// first, and an allowed request is not ended for waiting on a lock.
const LIVE_STREAM_LOOKUP_TIMEOUT: Duration = Duration::from_secs(45);

/// Whether anyone may reach `target` without signing in: an HTTP target that is
/// `public` and needs no approval.
pub fn target_shared_publicly(target: &Target) -> bool {
    !target.require_approval
        && matches!(&target.options, TargetOptions::Http(options) if options.public)
}

/// Whose live sessions an access change can affect.
#[derive(Debug, Clone)]
pub enum AccessChange {
    /// This user's role assignments changed.
    User(UserId),
    /// This target lost a role, was edited (it may no longer be public, or be
    /// bound to another host), or was deleted.
    Target(TargetId),
    /// A role went away: anyone may be affected.
    All,
}

/// What a session whose access could not be checked is taken for.
#[derive(Debug)]
enum Unchecked {
    /// Access was just taken away: the session closes.
    Revoked,
    /// The sweep: the session closes if a role of its user has just expired.
    /// Nothing is known to have changed for anyone else, so theirs stay until
    /// a later sweep can check them, and a database outage does not end every
    /// session.
    Sweep { expired: HashSet<UserId> },
}

impl Unchecked {
    fn closes(&self, user: UserId) -> bool {
        match self {
            Self::Revoked => true,
            Self::Sweep { expired } => expired.contains(&user),
        }
    }
}

impl Services {
    /// Ends the sessions and live proxied requests that `change`, once
    /// committed, no longer allows. Those to targets the user can still reach
    /// stay. Requests end on every node; a session closes on the node that
    /// holds it.
    ///
    /// The cluster is told to re-check its live requests before anything that
    /// can fail, and a session whose check errors is closed. If the sessions
    /// cannot be read at all, the next expiry sweep closes them.
    pub async fn close_sessions_no_longer_authorised(&self, change: AccessChange) {
        self.cluster
            .notify_global(ClusterNotification::LiveStreamsReauthorize);
        if let Err(error) = self
            .close_unauthorised_sessions(&change, &Unchecked::Revoked)
            .await
        {
            warn!(%error, ?change, "Could not close sessions after an access change; retrying on the next sweep");
        }
    }

    /// Close sessions whose role-based access has ended: their user no longer
    /// holds an active role assignment (not expired, not revoked) that grants
    /// the target. Run on the expiry sweep.
    ///
    /// Where a user's access cannot be checked, their sessions close if one of
    /// their role assignments expired after `since` (at any time, if `None`)
    /// and no later than `now`: an expiry is a revocation nobody announces.
    pub async fn close_sessions_without_role_access(
        &self,
        since: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<(), WarpgateError> {
        let mut query = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::RevokedAt.is_null())
            .filter(UserRoleAssignment::Column::ExpiresAt.lte(now));
        if let Some(since) = since {
            query = query.filter(UserRoleAssignment::Column::ExpiresAt.gt(since));
        }
        let expired = query
            .select_only()
            .column(UserRoleAssignment::Column::UserId)
            .distinct()
            .into_tuple::<UserId>()
            .all(&self.db)
            .await?
            .into_iter()
            .collect();
        self.close_unauthorised_sessions(&AccessChange::All, &Unchecked::Sweep { expired })
            .await
    }

    /// Includes sessions admitted by tickets that require role access: those of
    /// that origin, and any ticket on a target that acts under its user's name.
    /// Other ticket sessions are left to the ticket sweep.
    ///
    /// A signed-in user's HTTP session is left alone: it spans several
    /// targets, and each request is authorized on its own. What still runs
    /// from it is ended by [`Self::reauthorize_live_streams`].
    async fn close_unauthorised_sessions(
        &self,
        change: &AccessChange,
        unchecked: &Unchecked,
    ) -> Result<(), WarpgateError> {
        let acting_as_the_user = self.targets_acting_as_the_user(change).await?;
        let mut query = TargetSession::Entity::find()
            .join(
                JoinType::InnerJoin,
                TargetSession::Relation::UserSession.def(),
            )
            .join(JoinType::LeftJoin, TargetSession::Relation::Ticket.def())
            .filter(TargetSession::Column::Ended.is_null())
            .filter(
                Condition::any()
                    .add(
                        Condition::all()
                            .add(TargetSession::Column::TicketId.is_null())
                            .add(UserSession::Column::Protocol.ne(Protocol::Http.name())),
                    )
                    .add(Ticket::Column::Origin.eq(Ticket::TicketOrigin::RoleAccess))
                    .add(
                        Condition::all()
                            .add(TargetSession::Column::TicketId.is_not_null())
                            .add(TargetSession::Column::TargetId.is_in(acting_as_the_user)),
                    ),
            );
        query = match change {
            AccessChange::User(id) => query.filter(UserSession::Column::UserId.eq(*id)),
            AccessChange::Target(id) => query.filter(TargetSession::Column::TargetId.eq(*id)),
            AccessChange::All => query,
        };
        let open: Vec<(UserSessionId, TargetId, Option<UserId>)> = query
            .select_only()
            .column(TargetSession::Column::UserSessionId)
            .column(TargetSession::Column::TargetId)
            .column(UserSession::Column::UserId)
            .into_tuple()
            .all(&self.db)
            .await?;

        // `None`: this user's access could not be checked.
        let mut allowed: HashMap<UserId, Option<HashSet<TargetId>>> = HashMap::new();
        let mut lost: HashSet<UserSessionId> = HashSet::new();
        for (session, target, user) in open {
            // Sessions without a user (e.g. the admin token) are not role-admitted.
            let Some(user) = user else { continue };
            let targets = match allowed.entry(user) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    entry.insert(match self.config_provider.authorized_target_ids(user).await {
                        Ok(targets) => Some(targets),
                        Err(error) => {
                            warn!(%error, user_id=%user, closing=unchecked.closes(user), "Could not re-check a user's access");
                            None
                        }
                    })
                }
            };
            let ended = targets.as_ref().map_or_else(
                || unchecked.closes(user),
                |targets| !targets.contains(&target),
            );
            if ended {
                lost.insert(session);
            }
        }
        if !lost.is_empty() {
            info!(
                sessions = lost.len(),
                "Closing sessions whose user may no longer reach their target"
            );
        }
        self.close_admitted_sessions(AdmittedSessions(lost.into_iter().collect()))
            .await
    }

    /// The targets `change` can affect on which every ticket needs its user's
    /// role ([`TargetOptions::acts_as_the_user`]). A Kubernetes target whose
    /// options cannot be read counts as one: whom it acts as is not known.
    async fn targets_acting_as_the_user(
        &self,
        change: &AccessChange,
    ) -> Result<Vec<TargetId>, WarpgateError> {
        let mut query =
            target::Entity::find().filter(target::Column::Kind.eq(target::TargetKind::Kubernetes));
        if let AccessChange::Target(id) = change {
            query = query.filter(target::Column::Id.eq(*id));
        }
        Ok(query
            .all(&self.db)
            .await?
            .into_iter()
            .filter(|target| {
                serde_json::from_value::<TargetOptions>(target.options.clone())
                    .map_or(true, |options| options.acts_as_the_user())
            })
            .map(|target| target.id)
            .collect())
    }

    /// Ends this node's live proxied requests that may no longer run, by the
    /// rule that admitted each ([`LiveStreamKind`]): a role-based one when its
    /// user may no longer reach the target, a public one when the target is no
    /// longer public ([`target_shared_publicly`]). Any request also ends when
    /// its target is gone or is bound to another host than when it was opened.
    ///
    /// The browser session that carries them, and its requests to other
    /// targets, stay. A request whose check errors or takes longer than
    /// [`LIVE_STREAM_LOOKUP_TIMEOUT`] is ended too: the client can open it
    /// again, which authorizes it anew.
    pub async fn reauthorize_live_streams(&self) {
        // One read per target in a pass, however many visitors share it.
        let mut targets: HashMap<TargetId, Option<Target>> = HashMap::new();
        for (user_id, target_id, kind, opened_binding) in self.live_streams.in_use() {
            let target = match targets.entry(target_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(self.readable_target(target_id).await),
            };
            let allowed = match (target.as_ref(), kind) {
                (None, _) => false,
                (Some(_), LiveStreamKind::BindingOnly) => true,
                (Some(target), LiveStreamKind::Public) => target_shared_publicly(target),
                (Some(_), LiveStreamKind::RoleBased) => {
                    let lookup = self
                        .config_provider
                        .authorize_target_by_id(user_id, target_id);
                    still_authorised(user_id, target_id, lookup).await
                }
            };
            if !allowed {
                let ended = self.live_streams.cancel(user_id, target_id, kind);
                info!(%user_id, %target_id, ?kind, ended, "Ended live proxied requests to a target the user may no longer reach");
                continue;
            }
            let binding = target
                .as_ref()
                .and_then(|target| host_binding(&target.options));
            if binding != opened_binding {
                let ended = self.live_streams.cancel_bound(
                    user_id,
                    target_id,
                    kind,
                    opened_binding.as_deref(),
                );
                info!(%user_id, %target_id, ?kind, ended, "Ended live proxied requests opened against another host binding of the target");
            }
        }
    }

    /// Whether a live proxied request matching `query` runs on any node. A
    /// node that does not answer counts as running one.
    pub async fn live_streams_running(
        &self,
        query: &LiveStreamsQuery,
    ) -> Result<bool, WarpgateError> {
        Ok(self.live_streams.any_matches(query)
            || self.cluster.live_streams_on_peers(query).await?)
    }

    /// Whether `target_id` exists and is public now
    /// ([`target_shared_publicly`]). A target that cannot be read is not.
    pub async fn public_target_still_shared(&self, target_id: TargetId) -> bool {
        self.readable_target(target_id)
            .await
            .is_some_and(|target| target_shared_publicly(&target))
    }

    /// The [`host_binding`] `target_id` has now. `None` when the target is gone
    /// or cannot be read, which a caller takes for a changed binding.
    pub async fn current_host_binding(&self, target_id: TargetId) -> Option<Option<String>> {
        self.readable_target(target_id)
            .await
            .map(|target| host_binding(&target.options))
    }

    async fn readable_target(&self, target_id: TargetId) -> Option<Target> {
        target_in_time(target_id, self.config_provider.get_target_by_id(target_id)).await
    }

    /// Resolve the Warpgate user for a verified SSO response (creating the
    /// user if `auto_create_users` is set), then apply role and admin-role
    /// mappings ([`Self::map_sso_user`]). Returns the user and the login, for
    /// [`Self::record_accepted_sso_login`]; `None` when no user matches and
    /// auto-create is disabled, or several do.
    pub async fn resolve_and_map_sso_user(
        &self,
        provider_config: &SsoProviderConfig,
        response: &SsoLoginResponse,
    ) -> Result<Option<(AuthStateUserInfo, AuthCredential)>, WarpgateError> {
        let cp = self.config_provider.as_ref();
        let Some((user, login)) = crate::resolve_sso_user(cp, provider_config, response).await?
        else {
            return Ok(None);
        };
        self.map_sso_user(provider_config, response, &user).await?;
        Ok(Some((user, login)))
    }

    /// Keeps the provider's subject of `login`, by which `user_id` was signed
    /// in ([`ConfigProvider::record_sso_subject`]). Called only once the
    /// sign-in is accepted; a failure is logged and does not undo it.
    pub async fn record_accepted_sso_login(&self, user_id: UserId, login: &AuthCredential) {
        if let Err(error) = self
            .config_provider
            .record_sso_subject(user_id, login)
            .await
        {
            error!(%error, %user_id, "Could not store the subject of an SSO sign-in");
        }
    }

    /// Apply a verified SSO response's role mappings to `user`, the account it
    /// was resolved to. A user deleted since has no roles to map.
    ///
    /// If the mappings took an access role away, or failed partway (a role may
    /// already be gone), the user's sessions and live requests are re-checked.
    pub async fn map_sso_user(
        &self,
        provider_config: &SsoProviderConfig,
        response: &SsoLoginResponse,
        user: &AuthStateUserInfo,
    ) -> Result<(), WarpgateError> {
        if User::Entity::find_by_id(user.id)
            .one(&self.db)
            .await?
            .is_none()
        {
            return Ok(());
        }
        let cp = self.config_provider.as_ref();
        let mapped = crate::apply_sso_mappings(cp, provider_config, response, user).await;
        if !matches!(mapped, Ok(false)) {
            self.close_sessions_no_longer_authorised(AccessChange::User(user.id))
                .await;
        }
        mapped.map(|_| ())
    }
}

/// The answer of one access lookup of the live-request re-check, failing
/// closed: a lookup that errors, or does not answer within
/// [`LIVE_STREAM_LOOKUP_TIMEOUT`], counts as not authorised.
async fn still_authorised(
    user_id: UserId,
    target_id: TargetId,
    lookup: impl Future<Output = Result<bool, WarpgateError>>,
) -> bool {
    match tokio::time::timeout(LIVE_STREAM_LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(authorised)) => authorised,
        Ok(Err(error)) => {
            warn!(%error, %user_id, %target_id, "Could not re-check access of a live proxied request; treating it as revoked");
            false
        }
        Err(_) => {
            warn!(%user_id, %target_id, "Timed out re-checking access of a live proxied request; treating it as revoked");
            false
        }
    }
}

/// The answer of one target lookup of the live-request re-check, failing
/// closed like [`still_authorised`]: a target that cannot be read counts as
/// gone.
async fn target_in_time(
    target_id: TargetId,
    lookup: impl Future<Output = Result<Option<Target>, WarpgateError>>,
) -> Option<Target> {
    match tokio::time::timeout(LIVE_STREAM_LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => {
            warn!(%error, %target_id, "Could not re-read the target of a live proxied request; treating it as gone");
            None
        }
        Err(_) => {
            warn!(%target_id, "Timed out re-reading the target of a live proxied request; treating it as gone");
            None
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, ConnectionTrait, DatabaseConnection, ModelTrait};
    use tokio::sync::broadcast;
    use uuid::Uuid;
    use warpgate_common::{RoleId, TargetSessionId};
    use warpgate_db_entities::Ticket::TicketOrigin;
    use warpgate_db_entities::{Role, Target, TargetRoleAssignment};

    use super::LiveStreamKind::{BindingOnly, Public, RoleBased};
    use super::*;
    use crate::approvals::tests::delivery::test_services;

    async fn migrated_db() -> DatabaseConnection {
        warpgate_db_entities::Parameters::set_config_migration_values(
            warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        db
    }

    /// The first sweep of a node's life, which takes every past expiry as new.
    async fn sweep(services: &Services) {
        services
            .close_sessions_without_role_access(None, OffsetDateTime::now_utc())
            .await
            .unwrap();
    }

    async fn expire_roles(db: &DatabaseConnection, user_id: UserId, at: OffsetDateTime) {
        UserRoleAssignment::Entity::update_many()
            .col_expr(
                UserRoleAssignment::Column::ExpiresAt,
                sea_orm::sea_query::Expr::value(at),
            )
            .filter(UserRoleAssignment::Column::UserId.eq(user_id))
            .exec(db)
            .await
            .unwrap();
    }

    async fn user(db: &DatabaseConnection) -> UserId {
        let id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(id),
            username: Set(format!("user-{id}")),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn role(db: &DatabaseConnection) -> RoleId {
        let id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(id),
            name: Set(format!("role-{id}")),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn target(db: &DatabaseConnection) -> TargetId {
        let id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(id),
            name: Set(format!("target-{id}")),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::json!({"ssh": {"host": "h"}})),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn grant_user(db: &DatabaseConnection, user_id: UserId, role_id: RoleId) {
        UserRoleAssignment::Entity::idempotent_grant(db, user_id, role_id, None)
            .await
            .unwrap();
    }

    async fn grant_target(db: &DatabaseConnection, target_id: TargetId, role_id: RoleId) {
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn revoke_user_role(db: &DatabaseConnection, user_id: UserId, role_id: RoleId) {
        let assignment = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(user_id))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        let mut assignment: UserRoleAssignment::ActiveModel = assignment.into();
        assignment.revoked_at = Set(Some(OffsetDateTime::now_utc()));
        assignment.update(db).await.unwrap();
    }

    async fn session_over(
        db: &DatabaseConnection,
        protocol: Protocol,
        user_id: UserId,
        target_id: TargetId,
        ticket_id: Option<Uuid>,
    ) -> UserSessionId {
        let id = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(id),
            username: Set(Some("someone".into())),
            user_id: Set(Some(user_id)),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set(protocol.name().into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
            closed: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        TargetSession::ActiveModel {
            id: Set(TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(id),
            target_snapshot: Set(r#"{"name":"t"}"#.into()),
            target_id: Set(target_id),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            ticket_id: Set(ticket_id),
            node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    /// An open SSH session of `user_id` connected to `target_id`.
    async fn session(
        db: &DatabaseConnection,
        user_id: UserId,
        target_id: TargetId,
    ) -> UserSessionId {
        session_over(db, Protocol::Ssh, user_id, target_id, None).await
    }

    async fn ticket(
        db: &DatabaseConnection,
        user_id: UserId,
        target_id: TargetId,
        origin: TicketOrigin,
    ) -> Uuid {
        let id = Uuid::new_v4();
        Ticket::ActiveModel {
            id: Set(id),
            secret_hash: Set(String::new()),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            uses_left: Set(None),
            origin: Set(origin),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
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

    async fn fired(rx: &mut broadcast::Receiver<()>) -> bool {
        tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn removing_a_users_role_ends_only_the_sessions_it_granted() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, lost, kept) = (user(&db).await, role(&db).await, role(&db).await);
        let (lost_target, kept_target) = (target(&db).await, target(&db).await);
        grant_user(&db, alice, lost).await;
        grant_user(&db, alice, kept).await;
        grant_target(&db, lost_target, lost).await;
        grant_target(&db, kept_target, kept).await;
        let to_lost = session(&db, alice, lost_target).await;
        let to_kept = session(&db, alice, kept_target).await;

        revoke_user_role(&db, alice, lost).await;
        services
            .close_sessions_no_longer_authorised(AccessChange::User(alice))
            .await;

        assert!(ended(&db, to_lost).await);
        assert!(!ended(&db, to_kept).await);
    }

    #[tokio::test]
    async fn a_target_still_granted_through_another_role_keeps_its_session() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, lost, kept) = (user(&db).await, role(&db).await, role(&db).await);
        let shared = target(&db).await;
        for role_id in [lost, kept] {
            grant_user(&db, alice, role_id).await;
            grant_target(&db, shared, role_id).await;
        }
        let open = session(&db, alice, shared).await;

        revoke_user_role(&db, alice, lost).await;
        services
            .close_sessions_no_longer_authorised(AccessChange::User(alice))
            .await;

        assert!(!ended(&db, open).await);
    }

    #[tokio::test]
    async fn removing_a_target_from_a_role_ends_every_user_who_lost_it() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, bob) = (user(&db).await, user(&db).await);
        let (lost, kept) = (role(&db).await, role(&db).await);
        let shared = target(&db).await;
        grant_target(&db, shared, lost).await;
        grant_target(&db, shared, kept).await;
        grant_user(&db, alice, lost).await;
        grant_user(&db, bob, kept).await;
        let (alices, bobs) = (
            session(&db, alice, shared).await,
            session(&db, bob, shared).await,
        );

        TargetRoleAssignment::Entity::find_by_id((shared, lost))
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .delete(&db)
            .await
            .unwrap();
        services
            .close_sessions_no_longer_authorised(AccessChange::Target(shared))
            .await;

        assert!(ended(&db, alices).await);
        assert!(!ended(&db, bobs).await);
    }

    /// Only a ticket approved on the user's role access follows the role, over
    /// HTTP too, where the session is the ticket's alone.
    #[tokio::test]
    async fn removing_role_access_ends_only_sessions_of_role_access_tickets() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, ungranted) = (user(&db).await, target(&db).await);
        let follows = ticket(&db, alice, ungranted, TicketOrigin::RoleAccess).await;
        let approved = ticket(&db, alice, ungranted, TicketOrigin::AdminApproved).await;
        let ssh = session_over(&db, Protocol::Ssh, alice, ungranted, Some(follows)).await;
        let http = session_over(&db, Protocol::Http, alice, ungranted, Some(follows)).await;
        let other = session_over(&db, Protocol::Ssh, alice, ungranted, Some(approved)).await;

        services
            .close_sessions_no_longer_authorised(AccessChange::User(alice))
            .await;

        assert!(ended(&db, ssh).await);
        assert!(ended(&db, http).await);
        assert!(!ended(&db, other).await);
    }

    async fn kubernetes_target(db: &DatabaseConnection, impersonation: &str) -> TargetId {
        let id = target(db).await;
        let mut model = stored(db, id).await;
        model.kind = Set(Target::TargetKind::Kubernetes);
        model.options = Set(serde_json::json!({"kubernetes": {
            "cluster_url": "https://cluster",
            "tls": {"mode": "required", "verify": true},
            "auth": {"kind": "token", "token": "t"},
            "impersonation": impersonation,
        }}));
        model.update(db).await.unwrap();
        // The options are ones Warpgate can read.
        let stored = Target::Entity::find_by_id(id).one(db).await.unwrap();
        warpgate_common::Target::try_from(stored.unwrap()).unwrap();
        id
    }

    /// A target that acts under the user's name needs the user's role for any
    /// ticket: whoever issued it, its open session ends with the role. On every
    /// other target a session of an administrator's ticket goes on.
    #[tokio::test]
    async fn a_target_that_acts_as_the_user_ends_ticket_sessions_with_the_role() {
        for expires in [false, true] {
            let db = migrated_db().await;
            let services = test_services(&db).await;
            let (alice, granting) = (user(&db).await, role(&db).await);
            grant_user(&db, alice, granting).await;
            let mut open = vec![];
            for (target_id, protocol, acts_as_the_user) in [
                (
                    kubernetes_target(&db, "warpgate_username").await,
                    Protocol::Kubernetes,
                    true,
                ),
                (
                    kubernetes_target(&db, "off").await,
                    Protocol::Kubernetes,
                    false,
                ),
                (
                    kubernetes_target(&db, "allow_all").await,
                    Protocol::Kubernetes,
                    false,
                ),
                (target(&db).await, Protocol::Ssh, false),
            ] {
                grant_target(&db, target_id, granting).await;
                for origin in [TicketOrigin::AdminIssued, TicketOrigin::AdminApproved] {
                    let ticket = ticket(&db, alice, target_id, origin).await;
                    let id = session_over(&db, protocol, alice, target_id, Some(ticket)).await;
                    open.push((id, acts_as_the_user));
                }
            }

            sweep(&services).await;
            for (id, _) in &open {
                assert!(!ended(&db, *id).await, "the role is there");
            }

            if expires {
                let past = OffsetDateTime::now_utc() - time::Duration::minutes(1);
                expire_roles(&db, alice, past).await;
                sweep(&services).await;
            } else {
                revoke_user_role(&db, alice, granting).await;
                services
                    .close_sessions_no_longer_authorised(AccessChange::User(alice))
                    .await;
            }
            for (n, (id, acts_as_the_user)) in open.iter().enumerate() {
                assert_eq!(
                    ended(&db, *id).await,
                    *acts_as_the_user,
                    "session {n}, role expired: {expires}"
                );
            }
        }
    }

    /// A signed-in user's HTTP session is authorized per request instead; the
    /// SSH session on the same ungranted target is the control.
    #[tokio::test]
    async fn http_sessions_are_left_alone() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, ungranted) = (user(&db).await, target(&db).await);
        let ssh = session(&db, alice, ungranted).await;
        let http = session_over(&db, Protocol::Http, alice, ungranted, None).await;

        services
            .close_sessions_no_longer_authorised(AccessChange::All)
            .await;
        sweep(&services).await;

        assert!(ended(&db, ssh).await);
        assert!(!ended(&db, http).await);
    }

    #[tokio::test]
    async fn a_change_of_a_user_ends_that_users_sessions_only() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, bob, ungranted) = (user(&db).await, user(&db).await, target(&db).await);
        let (alices, bobs) = (
            session(&db, alice, ungranted).await,
            session(&db, bob, ungranted).await,
        );

        services
            .close_sessions_no_longer_authorised(AccessChange::User(alice))
            .await;

        assert!(ended(&db, alices).await);
        assert!(!ended(&db, bobs).await);
    }

    #[tokio::test]
    async fn an_sso_role_sync_reports_only_a_role_it_took_away() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, role_id) = (user(&db).await, role(&db).await);
        let role_name = format!("role-{role_id}");
        let alice = AuthStateUserInfo {
            id: alice,
            username: format!("user-{alice}"),
        };
        let sync = |assigned: Vec<String>| {
            services.config_provider.apply_sso_role_mappings(
                &alice,
                Some(vec![role_name.clone()]),
                assigned,
            )
        };

        assert!(!sync(vec![role_name.clone()]).await.unwrap(), "granted");
        assert!(!sync(vec![role_name.clone()]).await.unwrap(), "unchanged");
        assert!(sync(vec![]).await.unwrap(), "taken away");
        assert!(!sync(vec![]).await.unwrap(), "already gone");
    }

    #[tokio::test]
    async fn an_expired_role_assignment_ends_the_sessions_it_granted() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, expiring, target_id) = (user(&db).await, role(&db).await, target(&db).await);
        grant_target(&db, target_id, expiring).await;
        grant_user(&db, alice, expiring).await;
        let open = session(&db, alice, target_id).await;
        sweep(&services).await;
        assert!(!ended(&db, open).await);

        expire_roles(
            &db,
            alice,
            OffsetDateTime::now_utc() - time::Duration::minutes(1),
        )
        .await;
        sweep(&services).await;

        assert!(ended(&db, open).await);
    }

    /// A session whose re-check errors is closed (fail closed).
    #[tokio::test]
    async fn an_authorisation_error_closes_the_session() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, granting, target_id) = (user(&db).await, role(&db).await, target(&db).await);
        grant_user(&db, alice, granting).await;
        grant_target(&db, target_id, granting).await;
        let open = session(&db, alice, target_id).await;
        db.execute_unprepared("DROP TABLE target_roles")
            .await
            .unwrap();

        // Nothing is known to have changed: the sweep waits.
        sweep(&services).await;
        assert!(!ended(&db, open).await);

        services
            .close_sessions_no_longer_authorised(AccessChange::User(alice))
            .await;
        assert!(ended(&db, open).await);
    }

    /// An expired role is a revocation: where access cannot be checked, the
    /// sweep closes the sessions of a user who just lost one, and no others.
    #[tokio::test]
    async fn an_authorisation_error_closes_the_session_of_an_expired_role() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (granting, target_id) = (role(&db).await, target(&db).await);
        grant_target(&db, target_id, granting).await;
        let (alice, bob) = (user(&db).await, user(&db).await);
        grant_user(&db, alice, granting).await;
        grant_user(&db, bob, granting).await;
        let alices = session(&db, alice, target_id).await;
        let bobs = session(&db, bob, target_id).await;
        let now = OffsetDateTime::now_utc();
        expire_roles(&db, alice, now - time::Duration::minutes(1)).await;
        db.execute_unprepared("DROP TABLE target_roles")
            .await
            .unwrap();

        // An expiry an earlier sweep has dealt with is not a new one.
        services
            .close_sessions_without_role_access(Some(now - time::Duration::seconds(30)), now)
            .await
            .unwrap();
        assert!(!ended(&db, alices).await);

        services
            .close_sessions_without_role_access(Some(now - time::Duration::minutes(2)), now)
            .await
            .unwrap();
        assert!(ended(&db, alices).await);
        assert!(!ended(&db, bobs).await);
    }

    /// A re-check that cannot run at all is not lost: the next sweep closes
    /// the session. The cluster is still told to re-check its live requests.
    #[tokio::test]
    async fn a_failed_recheck_is_retried_and_streams_are_still_rechecked() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, ungranted) = (user(&db).await, target(&db).await);
        let open = session(&db, alice, ungranted).await;
        let mut notifications = services.cluster.subscribe();

        db.execute_unprepared("ALTER TABLE target_sessions RENAME TO away")
            .await
            .unwrap();
        services
            .close_sessions_no_longer_authorised(AccessChange::User(alice))
            .await;
        assert!(matches!(
            notifications.recv().await,
            Ok(ClusterNotification::LiveStreamsReauthorize)
        ));
        assert!(!ended(&db, open).await);

        db.execute_unprepared("ALTER TABLE away RENAME TO target_sessions")
            .await
            .unwrap();
        sweep(&services).await;
        assert!(ended(&db, open).await);
    }

    /// Needs no notification, as on a node that missed it.
    #[tokio::test]
    async fn a_revocation_ends_live_http_requests_to_the_lost_target_only() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, lost, kept) = (user(&db).await, role(&db).await, role(&db).await);
        let lost_target = http_target(&db, false).await;
        let kept_target = http_target(&db, false).await;
        grant_user(&db, alice, lost).await;
        grant_user(&db, alice, kept).await;
        grant_target(&db, lost_target, lost).await;
        grant_target(&db, kept_target, kept).await;
        let browser = Browser::new(&services);
        let mut to_lost = browser.stream(alice, lost_target, RoleBased, None);
        let mut to_kept = browser.stream(alice, kept_target, RoleBased, None);

        revoke_user_role(&db, alice, lost).await;
        services.reauthorize_live_streams().await;

        assert!(fired(&mut to_lost).await);
        assert!(!fired(&mut to_kept).await);
    }

    /// The error ends the stream, and the re-check goes on to the next one.
    #[tokio::test]
    async fn an_authorisation_error_ends_the_live_stream() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, bob, granting) = (user(&db).await, user(&db).await, role(&db).await);
        let target_id = http_target(&db, false).await;
        grant_user(&db, alice, granting).await;
        grant_user(&db, bob, granting).await;
        grant_target(&db, target_id, granting).await;
        let browser = Browser::new(&services);
        let mut alices = browser.stream(alice, target_id, RoleBased, None);
        let mut bobs = browser.stream(bob, target_id, RoleBased, None);
        services.reauthorize_live_streams().await;
        assert!(!fired(&mut alices).await);
        assert!(!fired(&mut bobs).await);

        db.execute_unprepared("DROP TABLE user_roles")
            .await
            .unwrap();
        services.reauthorize_live_streams().await;

        assert!(fired(&mut alices).await);
        assert!(fired(&mut bobs).await);
    }

    #[tokio::test(start_paused = true)]
    async fn an_access_lookup_that_never_answers_reads_as_revoked() {
        let (user_id, target_id) = (UserId(Uuid::new_v4()), TargetId(Uuid::new_v4()));
        assert!(still_authorised(user_id, target_id, async { Ok(true) }).await);
        assert!(!still_authorised(user_id, target_id, std::future::pending()).await);
    }

    /// An anonymous visitor of a public target.
    const ANONYMOUS: UserId = UserId(Uuid::nil());

    /// A browser session, open for as long as this value lives.
    struct Browser<'a> {
        services: &'a Services,
        close: broadcast::Sender<()>,
    }

    impl<'a> Browser<'a> {
        fn new(services: &'a Services) -> Self {
            Self {
                services,
                close: broadcast::channel(1).0,
            }
        }

        fn stream(
            &self,
            user_id: UserId,
            target_id: TargetId,
            kind: LiveStreamKind,
            host: Option<&str>,
        ) -> broadcast::Receiver<()> {
            self.services.live_streams.watch(
                self.close.subscribe(),
                user_id,
                target_id,
                kind,
                host.map(str::to_owned),
            )
        }
    }

    async fn http_target(db: &DatabaseConnection, public: bool) -> TargetId {
        let id = target(db).await;
        let mut model = stored(db, id).await;
        model.kind = Set(Target::TargetKind::Http);
        model.options = Set(serde_json::json!({"http": {"url": "http://h", "public": public}}));
        model.update(db).await.unwrap();
        id
    }

    async fn stored(db: &DatabaseConnection, id: TargetId) -> Target::ActiveModel {
        Target::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .into()
    }

    /// Binds the target to `host`; an empty one clears the binding.
    async fn rebind(db: &DatabaseConnection, id: TargetId, host: &str, public: bool) {
        let mut model = stored(db, id).await;
        model.options = Set(serde_json::json!({
            "http": {"url": "http://h", "public": public, "external_host": host}
        }));
        model.update(db).await.unwrap();
    }

    /// Whoever the visitor is: a signed-in user's roles play no part.
    #[tokio::test]
    async fn a_public_bypass_stream_ends_when_the_target_stops_being_public() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, target_id) = (user(&db).await, http_target(&db, true).await);
        let browser = Browser::new(&services);
        let mut anonymous = browser.stream(ANONYMOUS, target_id, Public, None);
        let mut signed_in = browser.stream(alice, target_id, Public, None);

        services.reauthorize_live_streams().await;
        assert!(!fired(&mut anonymous).await);
        assert!(!fired(&mut signed_in).await);

        rebind(&db, target_id, "", false).await;
        services.reauthorize_live_streams().await;
        assert!(fired(&mut anonymous).await);
        assert!(fired(&mut signed_in).await);
    }

    /// The user's own access outlives the target being public: each kind is
    /// held to its own rule.
    #[tokio::test]
    async fn a_role_based_stream_outlives_the_target_being_public() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, granting) = (user(&db).await, role(&db).await);
        let target_id = http_target(&db, true).await;
        grant_user(&db, alice, granting).await;
        grant_target(&db, target_id, granting).await;
        let browser = Browser::new(&services);
        let mut public = browser.stream(alice, target_id, Public, None);
        let mut by_role = browser.stream(alice, target_id, RoleBased, None);

        rebind(&db, target_id, "", false).await;
        services.reauthorize_live_streams().await;

        assert!(fired(&mut public).await);
        assert!(!fired(&mut by_role).await);
    }

    #[tokio::test]
    async fn a_public_bypass_stream_ends_when_the_target_requires_approval() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let target_id = http_target(&db, true).await;
        let browser = Browser::new(&services);
        let mut stream = browser.stream(ANONYMOUS, target_id, Public, None);

        let mut gated = stored(&db, target_id).await;
        gated.require_approval = Set(true);
        gated.update(&db).await.unwrap();
        services.reauthorize_live_streams().await;

        assert!(fired(&mut stream).await);
    }

    /// Gone or unreadable, bound or not: nothing vouches for the request.
    #[tokio::test]
    async fn a_deleted_or_unreadable_target_ends_its_streams() {
        for change in ["DELETE FROM targets", "DROP TABLE targets"] {
            let db = migrated_db().await;
            let services = test_services(&db).await;
            let (public, private) = (http_target(&db, true).await, http_target(&db, false).await);
            let bound = http_target(&db, false).await;
            rebind(&db, bound, "old.example", false).await;
            let browser = Browser::new(&services);
            let mut streams = [
                browser.stream(ANONYMOUS, public, Public, None),
                browser.stream(ANONYMOUS, private, BindingOnly, None),
                browser.stream(ANONYMOUS, bound, BindingOnly, Some("old.example")),
            ];
            services.reauthorize_live_streams().await;
            for stream in &mut streams {
                assert!(!fired(stream).await);
            }

            db.execute_unprepared(change).await.unwrap();
            services.reauthorize_live_streams().await;

            for stream in &mut streams {
                assert!(fired(stream).await, "{change}");
            }
            assert!(!services.public_target_still_shared(public).await);
            assert_eq!(services.current_host_binding(bound).await, None);
        }
    }

    /// Whatever admitted it, a request opened against a host the target is no
    /// longer bound to ends, and one opened against the current host stays.
    #[tokio::test]
    async fn a_changed_host_binding_ends_the_streams_opened_against_the_old_one() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let (alice, granting) = (user(&db).await, role(&db).await);
        let target_id = http_target(&db, true).await;
        rebind(&db, target_id, "old.example", true).await;
        grant_user(&db, alice, granting).await;
        grant_target(&db, target_id, granting).await;
        let browser = Browser::new(&services);
        let mut old = [RoleBased, Public, BindingOnly]
            .map(|kind| browser.stream(alice, target_id, kind, Some("old.example")));
        services.reauthorize_live_streams().await;
        for stream in &mut old {
            assert!(!fired(stream).await);
        }

        let mut new = [RoleBased, Public, BindingOnly]
            .map(|kind| browser.stream(alice, target_id, kind, Some("new.example")));
        rebind(&db, target_id, "new.example", true).await;
        services.reauthorize_live_streams().await;

        for stream in &mut old {
            assert!(fired(stream).await);
        }
        for stream in &mut new {
            assert!(!fired(stream).await);
        }
        assert_eq!(
            services.current_host_binding(target_id).await,
            Some(Some("new.example".into()))
        );
    }

    /// A cleared binding is a change, and so is a first one. An empty one is
    /// the same as none.
    #[tokio::test]
    async fn a_binding_cleared_or_set_ends_the_streams_opened_before() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let target_id = http_target(&db, true).await;
        let browser = Browser::new(&services);
        let mut bound = browser.stream(ANONYMOUS, target_id, Public, Some("old.example"));
        let mut unbound = browser.stream(ANONYMOUS, target_id, Public, None);

        rebind(&db, target_id, "", true).await;
        services.reauthorize_live_streams().await;
        assert!(fired(&mut bound).await);
        assert!(!fired(&mut unbound).await);

        rebind(&db, target_id, "new.example", true).await;
        services.reauthorize_live_streams().await;
        assert!(fired(&mut unbound).await);
    }

    /// A target that is not public, and a visitor with no role: neither rule
    /// applies to a ticket's or a token's request.
    #[tokio::test]
    async fn a_binding_only_stream_on_a_non_public_target_stays() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let target_id = http_target(&db, false).await;
        rebind(&db, target_id, "old.example", false).await;
        let browser = Browser::new(&services);
        let mut stream = browser.stream(ANONYMOUS, target_id, BindingOnly, Some("old.example"));

        services.reauthorize_live_streams().await;

        assert!(!fired(&mut stream).await);
    }

    /// An edit of a target is announced to every node, this one included.
    #[tokio::test]
    async fn a_target_change_notifies_every_node_and_ends_unshared_streams() {
        let db = migrated_db().await;
        let services = test_services(&db).await;
        let target_id = http_target(&db, false).await;
        let browser = Browser::new(&services);
        let mut stream = browser.stream(ANONYMOUS, target_id, Public, None);
        let mut notifications = services.cluster.subscribe();

        services
            .close_sessions_no_longer_authorised(AccessChange::Target(target_id))
            .await;

        assert!(matches!(
            notifications.recv().await,
            Ok(ClusterNotification::LiveStreamsReauthorize)
        ));
        services.reauthorize_live_streams().await;
        assert!(fired(&mut stream).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_lookup_that_never_answers_reads_as_gone() {
        let lookup = std::future::pending();
        assert!(
            target_in_time(TargetId(Uuid::new_v4()), lookup)
                .await
                .is_none()
        );
    }
}
