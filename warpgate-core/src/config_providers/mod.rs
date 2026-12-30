use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::Deref;

use warpgate_common::{TargetId, UserId};

mod db;
mod sso_user;

pub use db::DatabaseConfigProvider;
use enum_dispatch::enum_dispatch;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
pub(crate) use sso_user::{apply_sso_mappings, resolve_sso_user};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthState, AuthStateUserInfo, CredentialKind, CredentialPolicy,
    StoredCredential,
};
use warpgate_common::helpers::hash::hash_secret;
use warpgate_common::{
    FromTargetOptions, PostQuantumPolicy, Protocol, Secret, SpecificTarget, Target, TargetOptions,
    TargetOptionsVariant, User, WarpgateError,
};
use warpgate_db_entities as e;
use warpgate_sso::SsoProviderConfig;

use crate::login_protection::LoginProtectionService;

#[enum_dispatch]
pub enum ConfigProviderEnum {
    Database(DatabaseConfigProvider),
}

#[enum_dispatch(ConfigProviderEnum)]
#[allow(async_fn_in_trait)]
pub trait ConfigProvider {
    async fn list_users(&self) -> Result<Vec<User>, WarpgateError>;

    /// The one account `username` stands for, whatever the case of its
    /// letters; `None` if there is none or if several fit it. A sign-in
    /// resolves its account once, here or in [`Self::user_for_sso_credential`],
    /// and goes by the account's id from then on.
    async fn resolve_user(&self, username: &str) -> Result<Option<User>, WarpgateError>;

    async fn list_targets(&self) -> Result<Vec<Target>, WarpgateError>;

    async fn get_target_by_name(&self, name: &str) -> Result<Option<Target>, WarpgateError>;

    async fn get_target_by_id(&self, id: TargetId) -> Result<Option<Target>, WarpgateError>;

    async fn get_target_by_hostname(&self, hostname: &str)
    -> Result<Option<Target>, WarpgateError>;

    async fn validate_credential(
        &self,
        user_id: UserId,
        client_credential: &AuthCredential,
    ) -> Result<Option<StoredCredential>, WarpgateError>;

    async fn validate_public_key_offer(
        &self,
        user_id: UserId,
        kind: &russh::keys::Algorithm,
        public_key_bytes: &[u8],
    ) -> Result<bool, WarpgateError>;

    /// `None` also if the credential's account has a name that fits several, if
    /// the login's e-mail fits several accounts, or if an account would be
    /// created for a subject that another one has. The sign-in is not accepted
    /// by this: see [`Self::record_sso_subject`].
    async fn user_for_sso_credential(
        &self,
        client_credential: &AuthCredential,
        preferred_username: Option<String>,
        sso_config: SsoProviderConfig,
    ) -> Result<Option<AuthStateUserInfo>, WarpgateError>;

    /// Stores the `sub` of an accepted e-mail-matched login of `user_id` in
    /// a credential it matched that names the provider and has none, so the
    /// provider can switch to `match_by: subject` without entering every user's
    /// subject by hand.
    /// To be called once nothing can refuse the sign-in any more.
    async fn record_sso_subject(
        &self,
        user_id: UserId,
        login: &AuthCredential,
    ) -> Result<(), WarpgateError>;

    /// Returns whether a role was taken away.
    async fn apply_sso_role_mappings(
        &self,
        user: &AuthStateUserInfo,
        managed_role_names: Option<Vec<String>>,
        active_role_names: Vec<String>,
    ) -> Result<bool, WarpgateError>;

    /// Similar to `apply_sso_role_mappings` but operates on *admin* roles.
    async fn apply_sso_admin_role_mappings(
        &self,
        user: &AuthStateUserInfo,
        managed_admin_role_names: Option<Vec<String>>,
        active_admin_role_names: Vec<String>,
    ) -> Result<(), WarpgateError>;

    async fn get_credential_policy(
        &self,
        user_id: UserId,
        supported_credential_types: &[CredentialKind],
    ) -> Result<Option<Box<dyn CredentialPolicy + Sync + Send>>, WarpgateError>;

    async fn authorize_target_by_id(
        &self,
        user_id: UserId,
        target_id: TargetId,
    ) -> Result<bool, WarpgateError>;

    /// IDs of all targets the user is authorized for, in a single query.
    async fn authorized_target_ids(
        &self,
        user_id: UserId,
    ) -> Result<HashSet<TargetId>, WarpgateError>;

    async fn update_public_key_last_used(
        &self,
        credential: Option<AuthCredential>,
    ) -> Result<(), WarpgateError>;

    async fn validate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<ValidatedApiToken>, WarpgateError>;
}

pub struct ValidatedApiToken {
    pub id: Uuid,
    pub user: User,
}

/// Proof that a user authenticated for a given protocol, and so may be handed to
/// [`authorize_for_target`]. Every constructor corresponds to a real
/// authentication path, so a new protocol can't authorize a target by building an
/// [`AuthStateUserInfo`] out of thin air — it has to route through one of these.
#[derive(Clone)]
pub struct AuthorizedIdentity {
    user_info: AuthStateUserInfo,
    protocol: Protocol,
}

impl AuthorizedIdentity {
    /// From an [`AuthState`] that has reached [`AuthResult::Accepted`] — i.e. the
    /// per-protocol credential policy was satisfied. `None` otherwise, so the
    /// gate can't be reached with an unsatisfied state.
    pub fn from_auth_state(state: &AuthState) -> Option<Self> {
        match state.verify() {
            AuthResult::Accepted { user_info } => Some(Self {
                user_info,
                protocol: state.protocol(),
            }),
            AuthResult::Need(_) | AuthResult::Rejected => None,
        }
    }

    /// For a request already authenticated somewhere else:
    /// * [FullUserAuthorization::identity] - hTTP cookie session or API token
    /// * Kubernetes credential check
    ///
    /// Everything else must use [Self::from_auth_state]
    pub const fn for_authenticated_session(
        user_info: AuthStateUserInfo,
        protocol: Protocol,
    ) -> Self {
        Self {
            user_info,
            protocol,
        }
    }

    pub const fn user_info(&self) -> &AuthStateUserInfo {
        &self.user_info
    }

    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }
}

impl std::ops::Deref for AuthorizedIdentity {
    type Target = AuthStateUserInfo;

    fn deref(&self) -> &Self::Target {
        &self.user_info
    }
}

/// Converts a stored target into the target that a session connects to.
/// Every target that reaches a protocol client must pass through here,
/// because this applies the post-quantum policy
pub fn connectable_target(
    model: e::Target::Model,
    policy: &PostQuantumPolicy,
) -> Result<Target, WarpgateError> {
    let mut target = Target::try_from(model)?;
    target.options = target.options.for_connection(policy);
    Ok(target)
}

/// Proof that a user is authorized for a specific target (but not necessarily allowed to connect yet pending approval, see [ApprovedTarget]).
pub struct TargetAuthorization<O = TargetOptions> {
    user_info: AuthStateUserInfo,
    target: SpecificTarget<O>,
    protocol: Protocol,
    ticket_id: Option<Uuid>,
    /// Set when the user's role access to the target is what authorized this
    /// (no ticket): the session is then only recorded while the role is held.
    role_access: bool,
}

impl TargetAuthorization {
    pub fn new(
        user_info: AuthStateUserInfo,
        target: Target,
        protocol: Protocol,
        ticket_id: Option<Uuid>,
    ) -> Self {
        Self {
            user_info,
            target: SpecificTarget::new(target),
            protocol,
            ticket_id,
            role_access: false,
        }
    }

    pub fn narrow<O: TargetOptionsVariant>(self) -> Result<TargetAuthorization<O>, WarpgateError> {
        if O::PROTOCOL != self.protocol {
            return Err(WarpgateError::InvalidTarget);
        }
        Ok(TargetAuthorization {
            user_info: self.user_info,
            target: self.target.narrow()?,
            protocol: self.protocol,
            ticket_id: self.ticket_id,
            role_access: self.role_access,
        })
    }
}

impl<O> TargetAuthorization<O> {
    pub const fn user_info(&self) -> &AuthStateUserInfo {
        &self.user_info
    }

    /// The target this authorization was granted for. Carrying it means a dial
    /// site never has to re-resolve — and so can't resolve a *different* one.
    pub fn target(&self) -> &Target {
        &self.target
    }

    pub const fn specific_target(&self) -> &SpecificTarget<O> {
        &self.target
    }

    pub const fn options(&self) -> &O {
        self.target.options()
    }

    /// The protocol the authorizing authentication ran under.
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The ticket this authorization came from, if any.
    pub const fn ticket_id(&self) -> Option<Uuid> {
        self.ticket_id
    }

    /// The user, if their role access is what authorized this (no ticket).
    pub(crate) fn role_access_of(&self) -> Option<UserId> {
        self.role_access.then_some(self.user_info.id)
    }
}

impl ApprovedTarget {
    /// Narrows the capability to one protocol's options variant. The admission
    /// is unchanged — only the type gets more precise.
    pub fn narrow<O: TargetOptionsVariant>(self) -> Result<ApprovedTarget<O>, WarpgateError> {
        Ok(ApprovedTarget(self.0.narrow()?))
    }
}

/// Proof that user is both authorized for a target and has approval, if needed. This is the final pre-connection green light. Not cloneable because one instance = one connection
pub struct ApprovedTarget<O = TargetOptions>(TargetAuthorization<O>);

impl<O> std::fmt::Debug for ApprovedTarget<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedTarget")
            .field("target", &self.0.target().name)
            .field("user", &self.0.user_info().username)
            .finish()
    }
}

impl<O> ApprovedTarget<O> {
    pub(crate) const fn new(authorization: TargetAuthorization<O>) -> Self {
        Self(authorization)
    }

    pub fn into_parts(self) -> (AuthStateUserInfo, SpecificTarget<O>) {
        (self.0.user_info, self.0.target)
    }
}

impl<O: FromTargetOptions> ApprovedTarget<O> {
    /// See [`TargetOptions::for_connection`]
    pub(crate) fn for_connection(
        mut self,
        policy: &PostQuantumPolicy,
    ) -> Result<Self, WarpgateError> {
        self.0.target = self.0.target.for_connection(policy)?;
        Ok(self)
    }
}

impl<O> Deref for ApprovedTarget<O> {
    type Target = TargetAuthorization<O>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Checks whether the user may access the target; `Ok(None)` means not
/// authorized.
///
/// Takes the resolved [`Target`] rather than a name so the authorization and the
/// subsequent connection are provably about the same row.
pub async fn authorize_for_target<C: ConfigProvider + ?Sized>(
    config_provider: &C,
    identity: &AuthorizedIdentity,
    target: Target,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    Ok(config_provider
        .authorize_target_by_id(identity.user_info.id, target.id)
        .await?
        .then(|| TargetAuthorization {
            role_access: true,
            ..TargetAuthorization::new(identity.user_info.clone(), target, identity.protocol, None)
        }))
}

/// Resolves the target by name and checks authorization. A target that
/// doesn't exist and one the user may not reach are the same `None` here, so
/// a caller can't be used as a target-existence oracle.
pub async fn authorize_for_target_by_name<C: ConfigProvider + ?Sized>(
    config_provider: &C,
    identity: &AuthorizedIdentity,
    target_name: &str,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    match config_provider.get_target_by_name(target_name).await? {
        Some(target) => authorize_for_target(config_provider, identity, target).await,
        None => Ok(None),
    }
}

/// Whether the user of a session is still admitted: the user exists and their
/// allowed IP ranges admit `remote_ip`, whether a ticket or a sign-in started
/// the session. Judged where a sign-in completes, on every protocol
/// ([`crate::WarpgateServerHandle::set_user_info`]), and on every later
/// request of a web session. Only these administrator-controlled rules
/// are judged on later requests of a signed-in session; an automatic lockout
/// or address block stops new sign-ins and ticket use (see
/// [`authorize_and_spend_ticket`]) but does not end a live session. A user that cannot
/// be loaded is not admitted.
pub async fn session_user_still_admitted(
    db: &DatabaseConnection,
    user_id: UserId,
    remote_ip: Option<IpAddr>,
) -> Result<bool, WarpgateError> {
    Ok(admitted_user(db, user_id, remote_ip).await?.is_some())
}

/// Whether a sign-in may still complete: the rule of
/// [`session_user_still_admitted`], and the account still has the name the
/// sign-in started with. A rename ends the account's sign-ins in progress, on
/// every node, as it ends its sessions.
pub(crate) async fn sign_in_still_admitted(
    db: &DatabaseConnection,
    user_info: &AuthStateUserInfo,
    remote_ip: Option<IpAddr>,
) -> Result<bool, WarpgateError> {
    Ok(admitted_user(db, user_info.id, remote_ip)
        .await?
        .is_some_and(|user| user.username == user_info.username))
}

async fn admitted_user(
    db: &DatabaseConnection,
    user_id: UserId,
    remote_ip: Option<IpAddr>,
) -> Result<Option<User>, WarpgateError> {
    let Some(user) = e::User::Entity::find_by_id(user_id).one(db).await? else {
        warn!(%user_id, "User of a session not found");
        return Ok(None);
    };
    let Ok(user) = User::try_from(user) else {
        warn!(%user_id, "User of a session could not be loaded");
        return Ok(None);
    };
    let admitted = crate::auth_state_store::check_ip_allowed(
        user.allowed_ip_ranges.as_ref(),
        remote_ip,
        &user.username,
    )
    .is_ok();
    Ok(admitted.then_some(user))
}

pub async fn authorize_and_spend_ticket(
    db: &DatabaseConnection,
    login_protection: &LoginProtectionService,
    secret: &Secret<String>,
    remote_ip: Option<IpAddr>,
    protocol: Protocol,
    policy: &PostQuantumPolicy,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    match validate_ticket(db, login_protection, secret, remote_ip, protocol, policy).await? {
        Some(ticket) => ticket.spend(db).await,
        None => Ok(None),
    }
}

/// A valid ticket credential, which has not yet consumed a use. This can identify
/// requests joining an existing session even after its final use was consumed.
/// Only `spend` can turn it into authorization for a new session.
pub struct ValidatedTicket {
    authorization: TargetAuthorization,
    id: Uuid,
}

impl ValidatedTicket {
    pub const fn id(&self) -> Uuid {
        self.id
    }

    pub const fn user_info(&self) -> &AuthStateUserInfo {
        self.authorization.user_info()
    }

    pub fn target(&self) -> &Target {
        self.authorization.target()
    }

    /// For joining a session this ticket already opened, so no use is spent.
    /// `validate_ticket` has already re-checked expiry and revocation.
    pub fn join(self) -> TargetAuthorization {
        self.authorization
    }

    pub async fn spend(
        self,
        db: &DatabaseConnection,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        match e::Ticket::spend_use(db, self.id).await {
            Ok(()) => Ok(Some(self.authorization)),
            Err(WarpgateError::InvalidTicket(_)) => {
                warn!(ticket_id = %self.id, "Ticket is revoked or used up");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// Whether a browser session started from a ticket may keep serving requests
/// on that ticket: the ticket still exists, has not expired, and, when it was
/// auto-approved on the user's role access ([`e::Ticket::TicketOrigin::RoleAccess`]),
/// the user still has an active role granting its target. Any other ticket
/// grants its target whatever the roles. Uses left do not matter: a use is
/// spent when the ticket starts the session.
pub async fn ticket_session_still_grants(
    db: &DatabaseConnection,
    ticket_id: Uuid,
    user_id: UserId,
) -> Result<bool, WarpgateError> {
    let Some(ticket) = e::Ticket::Entity::find_by_id(ticket_id).one(db).await? else {
        return Ok(false);
    };
    if ticket.expired_at(OffsetDateTime::now_utc()) {
        return Ok(false);
    }
    if ticket.origin == e::Ticket::TicketOrigin::RoleAccess {
        return db::has_role_access(db, user_id, ticket.target_id).await;
    }
    Ok(true)
}

pub async fn validate_ticket(
    db: &DatabaseConnection,
    login_protection: &LoginProtectionService,
    secret: &Secret<String>,
    remote_ip: Option<IpAddr>,
    protocol: Protocol,
    policy: &PostQuantumPolicy,
) -> Result<Option<ValidatedTicket>, WarpgateError> {
    // Spending a ticket is a login, so a blocked IP can't do it either. Checked ahead of the
    // lookup so a blocked caller can't use this as a ticket-existence oracle.
    if let Some(ip) = remote_ip
        && login_protection.check_ip_blocked(&ip).await?.is_some()
    {
        warn!("Ticket presented from a blocked IP: {ip}");
        return Ok(None);
    }

    let ticket = {
        e::Ticket::Entity::find()
            .filter(e::Ticket::Column::SecretHash.eq(hash_secret(secret.expose_secret())))
            .one(db)
            .await?
    };
    if let Some(ticket) = ticket {
        if ticket.expired_at(OffsetDateTime::now_utc()) {
            warn!("Ticket has expired: {}", &ticket.id);
            return Ok(None);
        }

        let Some(ticket_user) = e::User::Entity::find_by_id(ticket.user_id).one(db).await? else {
            return Err(WarpgateError::UserNotFound(ticket.user_id.to_string()));
        };
        let user = User::try_from(ticket_user)?;

        // A ticket is only as good as its user, and this path mints authorization
        // directly, bypassing the auth state store where interactive logins are
        // vetted. A denied user returns the missing-ticket shape, preserving the
        // no-existence-oracle property.
        if !crate::auth_state_store::vet_credential_bearer(login_protection, &user, remote_ip)
            .await?
        {
            return Ok(None);
        }

        let Some(ticket_target) = e::Target::Entity::find_by_id(ticket.target_id)
            .one(db)
            .await?
        else {
            warn!("Ticket target not found: {}", &ticket.target_id);
            return Ok(None);
        };

        let target = connectable_target(ticket_target, policy)?;

        if target.options.protocol() != protocol {
            warn!(
                "Ticket {} is for a {:?} target, presented over {:?}",
                &ticket.id,
                target.options.protocol(),
                protocol
            );
            return Ok(None);
        }

        // A ticket binds user↔target directly and mints the proof without a
        // role check, unless role access was the only reason it was issued.
        if ticket.origin == e::Ticket::TicketOrigin::RoleAccess
            && !db::has_role_access(db, user.id, target.id).await?
        {
            warn!(
                "Ticket {} needs role access to its target, which its user no longer has",
                &ticket.id
            );
            return Ok(None);
        }

        Ok(Some(ValidatedTicket {
            id: ticket.id,
            authorization: TargetAuthorization::new(
                (&user).into(),
                target,
                protocol,
                Some(ticket.id),
            ),
        }))
    } else {
        warn!("Ticket not found");
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast;
    use warpgate_common::auth::CredentialPolicyResponse;
    use warpgate_common::{TargetHTTPOptions, TargetSSHOptions, Tls, UserSessionId};

    use super::*;

    fn http_target() -> Target {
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

    #[test]
    fn specific_narrows_only_matching_kind_and_protocol() {
        let user = AuthStateUserInfo {
            id: UserId(Uuid::new_v4()),
            username: "alice".into(),
        };

        let narrowed = TargetAuthorization::new(user.clone(), http_target(), Protocol::Http, None)
            .narrow::<TargetHTTPOptions>();
        assert!(narrowed.is_ok_and(|a| a.options().url == "http://target"));

        let wrong_kind =
            TargetAuthorization::new(user.clone(), http_target(), Protocol::Http, None)
                .narrow::<TargetSSHOptions>();
        assert!(wrong_kind.is_err());

        let wrong_protocol = TargetAuthorization::new(user, http_target(), Protocol::Ssh, None)
            .narrow::<TargetHTTPOptions>();
        assert!(wrong_protocol.is_err());
    }

    /// A migrated database holding one user, one HTTP target and one ticket for
    /// it, so the ticket tests differ only in what they set up differently.
    #[cfg(feature = "sqlite")]
    async fn ticket_fixture(
        require_approval: bool,
        uses_left: Option<i16>,
    ) -> (
        DatabaseConnection,
        LoginProtectionService,
        Target,
        Uuid,
        Secret<String>,
    ) {
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database};
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let login_protection = LoginProtectionService::new(db.clone()).await.unwrap();

        let target = http_target();
        let user_id = UserId(Uuid::new_v4());
        e::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        e::Target::ActiveModel {
            id: Set(target.id),
            name: Set(target.name.clone()),
            description: Set(String::new()),
            kind: Set(e::Target::TargetKind::Http),
            options: Set(serde_json::to_value(&target.options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(require_approval),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let ticket_id = Uuid::new_v4();
        e::Ticket::ActiveModel {
            id: Set(ticket_id),
            secret_hash: Set(hash_secret("t1cket")),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target.id),
            uses_left: Set(uses_left),
            origin: Set(e::Ticket::TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();

        (
            db,
            login_protection,
            target,
            ticket_id,
            Secret::new("t1cket".to_string()),
        )
    }

    /// The user of a web session is judged by the rules the session started
    /// under: gone, or outside their allowed IP ranges, ends it.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_web_sessions_user_is_vetted_again() {
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, IntoActiveModel};

        let (db, _login_protection, _target, ticket_id, _secret) =
            ticket_fixture(false, None).await;
        let ticket = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let user_id = ticket.user_id;
        let inside: Option<IpAddr> = Some("10.1.2.3".parse().unwrap());
        let outside: Option<IpAddr> = Some("192.0.2.1".parse().unwrap());
        let admitted = |ip| session_user_still_admitted(&db, user_id, ip);

        // No ranges set: admitted from anywhere.
        assert!(admitted(inside).await.unwrap());
        assert!(admitted(outside).await.unwrap());
        assert!(admitted(None).await.unwrap());

        let mut user = e::User::Entity::find_by_id(user_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        user.allowed_ip_ranges = Set(serde_json::json!(["10.0.0.0/8"]));
        user.update(&db).await.unwrap();

        assert!(admitted(inside).await.unwrap());
        assert!(!admitted(outside).await.unwrap());

        // A user that is gone (or never was), or a nil id, is not admitted.
        assert!(
            !session_user_still_admitted(&db, UserId(Uuid::nil()), inside)
                .await
                .unwrap()
        );
        assert!(
            !session_user_still_admitted(&db, UserId(Uuid::new_v4()), inside)
                .await
                .unwrap()
        );
    }

    /// A ticket's spend is atomic with its authorization, gated target or not:
    /// an exhausted ticket establishes nothing, and a live one is down a use
    /// the moment the session exists — the administrator gate refunds through
    /// the question's row if it turns the session away.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_gated_targets_ticket_spends_at_authorization() {
        let (db, login_protection, _target, _ticket_id, secret) =
            ticket_fixture(true, Some(0)).await;

        let authorization = authorize_and_spend_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap();
        assert!(authorization.is_none());

        let (db, login_protection, _target, ticket_id, secret) =
            ticket_fixture(true, Some(1)).await;
        assert!(
            authorize_and_spend_ticket(
                &db,
                &login_protection,
                &secret,
                None,
                Protocol::Http,
                &PostQuantumPolicy::default()
            )
            .await
            .unwrap()
            .is_some()
        );
        assert_eq!(
            e::Ticket::Entity::find_by_id(ticket_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .uses_left,
            Some(0),
        );
    }

    /// Two presentations of a 1-use ticket race on the spend; only one may be
    /// authorized, however they interleave.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_ticket_spend_is_atomic_with_its_authorization() {
        let (db, login_protection, target, ticket_id, secret) =
            ticket_fixture(false, Some(1)).await;

        let first = validate_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap();
        let second = validate_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap();
        let (first, second) = tokio::join!(first.spend(&db), second.spend(&db));
        let authorizations: Vec<_> = [first.unwrap(), second.unwrap()]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(authorizations.len(), 1);
        // The ticket travels with the authorization so the target session it
        // opens can record which ticket opened it.
        assert!(
            authorizations
                .iter()
                .all(|authorization| authorization.target().id == target.id
                    && authorization.ticket_id() == Some(ticket_id))
        );

        let second = authorize_and_spend_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap();
        assert!(second.is_none());

        assert_eq!(
            e::Ticket::Entity::find_by_id(ticket_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .uses_left,
            Some(0)
        );
    }

    /// A session keeps its ticket's grant while the ticket exists and has not
    /// expired. The role matters only to a ticket approved on role access, and
    /// spent uses matter to none.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_ticket_session_keeps_its_grant_only_while_the_ticket_does() {
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use warpgate_db_entities::Ticket::TicketOrigin;

        use crate::approvals::tests::{set_role_revoked, ticket_with_the_users_role};

        let (db, ..) = ticket_fixture(false, None).await;
        for origin in [
            TicketOrigin::AdminIssued,
            TicketOrigin::AdminApproved,
            TicketOrigin::RoleAccess,
        ] {
            let (ticket_id, user_id, _, role_id) = ticket_with_the_users_role(&db, origin).await;
            let grants = || async {
                ticket_session_still_grants(&db, ticket_id, user_id)
                    .await
                    .unwrap()
            };
            let set = |uses_left, expiry| {
                e::Ticket::ActiveModel {
                    id: Set(ticket_id),
                    uses_left: Set(uses_left),
                    expiry: Set(expiry),
                    ..Default::default()
                }
                .update(&db)
            };
            let hour = time::Duration::hours(1);

            set(Some(0), Some(OffsetDateTime::now_utc() + hour))
                .await
                .unwrap();
            assert!(grants().await, "{origin:?}: spent uses");

            set_role_revoked(&db, user_id, role_id, true).await;
            assert_eq!(
                grants().await,
                origin != TicketOrigin::RoleAccess,
                "{origin:?}: role revoked"
            );
            set_role_revoked(&db, user_id, role_id, false).await;
            assert!(grants().await, "{origin:?}: role back");

            set(None, Some(OffsetDateTime::now_utc() - hour))
                .await
                .unwrap();
            assert!(!grants().await, "{origin:?}: expired");

            set(None, None).await.unwrap();
            assert!(grants().await, "{origin:?}: no expiry");
            e::Ticket::Entity::delete_by_id(ticket_id)
                .exec(&db)
                .await
                .unwrap();
            assert!(!grants().await, "{origin:?}: deleted");
        }
    }

    /// An auto-approved ticket works only while an active role assignment
    /// grants its user the target.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_role_bound_ticket_is_refused_without_role_access() {
        use sea_orm::ActiveValue::Set;
        use sea_orm::sea_query::Expr;
        use warpgate_common::RoleId;

        let (db, login_protection, target, ticket_id, secret) = ticket_fixture(false, None).await;
        let policy = PostQuantumPolicy::default();
        let validate = || {
            validate_ticket(
                &db,
                &login_protection,
                &secret,
                None,
                Protocol::Http,
                &policy,
            )
        };
        let user_id = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .user_id;

        e::Ticket::Entity::update_many()
            .col_expr(
                e::Ticket::Column::Origin,
                Expr::value(e::Ticket::TicketOrigin::RoleAccess),
            )
            .exec(&db)
            .await
            .unwrap();
        assert!(validate().await.unwrap().is_none());

        let role_id = RoleId(Uuid::new_v4());
        e::Role::Entity::insert(e::Role::ActiveModel {
            id: Set(role_id),
            name: Set("ops".into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        e::TargetRoleAssignment::Entity::insert(e::TargetRoleAssignment::ActiveModel {
            target_id: Set(target.id),
            role_id: Set(role_id),
        })
        .exec(&db)
        .await
        .unwrap();
        e::UserRoleAssignment::Entity::insert(e::UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(None),
            expires_at: Set(None),
            revoked_at: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        assert!(validate().await.unwrap().is_some());

        e::UserRoleAssignment::Entity::update_many()
            .col_expr(
                e::UserRoleAssignment::Column::RevokedAt,
                Expr::value(Some(OffsetDateTime::now_utc())),
            )
            .exec(&db)
            .await
            .unwrap();
        assert!(validate().await.unwrap().is_none());
    }

    struct FixedPolicy(bool);
    impl CredentialPolicy for FixedPolicy {
        fn is_sufficient(
            &self,
            _p: Protocol,
            _c: &HashSet<CredentialKind>,
        ) -> CredentialPolicyResponse {
            if self.0 {
                CredentialPolicyResponse::Ok
            } else {
                CredentialPolicyResponse::Need([CredentialKind::Password].into_iter().collect())
            }
        }
    }

    fn auth_state(satisfied: bool) -> AuthState {
        let (tx, _rx) = broadcast::channel(1);
        AuthState::new(
            UserSessionId(Uuid::new_v4()),
            None,
            AuthStateUserInfo {
                id: UserId(Uuid::nil()),
                username: "alice".into(),
            },
            Protocol::Kubernetes,
            String::new(),
            Box::new(FixedPolicy(satisfied)),
            tx,
            None,
        )
    }

    #[test]
    fn identity_minted_only_from_accepted_state() {
        // Accepted → a sealed identity carrying the state's protocol and user.
        let accepted = AuthorizedIdentity::from_auth_state(&auth_state(true))
            .expect("an accepted state yields an identity");
        assert_eq!(accepted.protocol(), Protocol::Kubernetes);
        assert_eq!(accepted.user_info().username, "alice");

        // An unsatisfied policy yields no identity, so `authorize_for_target`
        // can't be reached from a state that never passed the policy.
        assert!(AuthorizedIdentity::from_auth_state(&auth_state(false)).is_none());
    }
}
