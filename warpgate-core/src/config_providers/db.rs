use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use data_encoding::BASE64;
use sea_orm::sea_query::{Expr, ExprTrait, IntoIden, Query};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection,
    EntityTrait, ModelTrait, QueryFilter, QueryOrder, Set,
};
use time::OffsetDateTime;
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use warpgate_common::auth::{
    AllCredentialsPolicy, AnySingleCredentialPolicy, AuthCredential, AuthStateUserInfo,
    CredentialKind, CredentialPolicy, MfaEnforcementPolicy, PerProtocolCredentialPolicy,
    SsoIdentity, StoredCredential, StoredCredentialFingerprint, StoredCredentialKind,
};
use warpgate_common::helpers::hash::{hash_secret, verify_password_hash};
use warpgate_common::helpers::otp::verify_totp;
use warpgate_common::{
    PostQuantumPolicy, PostQuantumService, Protocol, Target, TargetId, User, UserAuthCredential,
    UserId, UserPublicKeyCredential, UserRequireCredentialsPolicy, UserSsoCredential,
    WarpgateError, host_binding_conflict,
};
use warpgate_db_entities as entities;
use warpgate_sso::SsoProviderConfig;

use super::{ConfigProvider, ValidatedApiToken, connectable_target};
use crate::CachedParameter;
use crate::login_protection::LoginProtectionService;

pub struct DatabaseConfigProvider {
    db: DatabaseConnection,
    post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
}

/// Joins active (non-revoked, non-expired) user role assignments to target
/// role assignments; callers add the authorization predicates and selection.
fn active_role_assignment_query() -> sea_orm::sea_query::SelectStatement {
    Query::select()
        .from(entities::UserRoleAssignment::Entity)
        .inner_join(
            entities::TargetRoleAssignment::Entity,
            Expr::col((
                entities::UserRoleAssignment::Entity,
                entities::UserRoleAssignment::Column::RoleId,
            ))
            .equals((
                entities::TargetRoleAssignment::Entity,
                entities::TargetRoleAssignment::Column::RoleId,
            )),
        )
        .cond_where(entities::UserRoleAssignment::Entity::active_condition(
            entities::UserRoleAssignment::Entity.into_iden(),
        ))
        .to_owned()
}

/// SQL `EXISTS`-style check for a query built with [`Query::select`].
trait SelectExists {
    /// Whether the query matches at least one row; selects a constant instead
    /// of any column data.
    async fn exists(&mut self, db: &DatabaseConnection) -> Result<bool, WarpgateError>;
}

impl SelectExists for sea_orm::sea_query::SelectStatement {
    async fn exists(&mut self, db: &DatabaseConnection) -> Result<bool, WarpgateError> {
        self.expr(Expr::val(1)).limit(1);
        Ok(db.query_one(&*self).await?.is_some())
    }
}

/// Whether an active role assignment grants the user the target.
pub(super) async fn has_role_access(
    db: &DatabaseConnection,
    user_id: UserId,
    target_id: TargetId,
) -> Result<bool, WarpgateError> {
    active_role_assignment_query()
        .and_where(
            Expr::col((
                entities::UserRoleAssignment::Entity,
                entities::UserRoleAssignment::Column::UserId,
            ))
            .eq(user_id),
        )
        .and_where(
            Expr::col((
                entities::TargetRoleAssignment::Entity,
                entities::TargetRoleAssignment::Column::TargetId,
            ))
            .eq(target_id),
        )
        .exists(db)
        .await
}

/// What one reconcile did, for the caller's log line.
struct SshKeySync {
    unchanged: usize,
    added: usize,
    removed: usize,
}

fn desired_ldap_ssh_keys(
    ldap_user: Option<&warpgate_ldap::LdapUser>,
) -> Result<HashSet<String>, WarpgateError> {
    // Normalised so a key that differs only by its comment is the same key
    let mut desired = HashSet::new();
    // Deleted/moved user should have their LDAP-backed keys removed asap
    for ssh_key in ldap_user.into_iter().flat_map(|u| &u.ssh_public_keys) {
        let ssh_key = ssh_key.trim();
        if ssh_key.is_empty() {
            continue;
        }
        if let Ok(mut key) = russh::keys::PublicKey::from_openssh(ssh_key) {
            key.set_comment("");
            desired.insert(key.to_openssh().map_err(russh::keys::Error::from)?);
        } else {
            warn!("Invalid SSH key from LDAP: {}", ssh_key);
        }
    }
    Ok(desired)
}

/// LDAP keys need reconcillation because key IDs are used for approval bypass matching
async fn reconcile_ldap_ssh_keys(
    db: &DatabaseConnection,
    user_id: UserId,
    desired: HashSet<String>,
) -> Result<SshKeySync, WarpgateError> {
    let existing = entities::PublicKeyCredential::Entity::find()
        .filter(entities::PublicKeyCredential::Column::UserId.eq(user_id))
        .all(db)
        .await?;

    let mut present = HashSet::new();
    let mut withdrawn = vec![];
    for row in existing {
        if desired.contains(&row.openssh_public_key) {
            present.insert(row.openssh_public_key);
        } else {
            withdrawn.push(row.id);
        }
    }

    let removed = withdrawn.len();
    if !withdrawn.is_empty() {
        entities::PublicKeyCredential::Entity::delete_many()
            .filter(entities::PublicKeyCredential::Column::Id.is_in(withdrawn))
            .exec(db)
            .await?;
    }

    let mut added = 0;
    for openssh_key in desired.difference(&present) {
        entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            date_added: Set(Some(OffsetDateTime::now_utc())),
            last_used: Set(None),
            label: Set("Public key synchronized from LDAP".to_string()),
            ..entities::PublicKeyCredential::ActiveModel::from(UserPublicKeyCredential {
                key: openssh_key.clone().into(),
            })
        }
        .insert(db)
        .await?;
        added += 1;
    }

    Ok(SshKeySync {
        unchanged: present.len(),
        added,
        removed,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LdapKeySync {
    Always,
    OnMiss,
}

async fn stored_public_key(
    db: &DatabaseConnection,
    user: &entities::User::Model,
    openssh_public_key: &str,
) -> Result<Option<StoredCredential>, WarpgateError> {
    Ok(user
        .find_related(entities::PublicKeyCredential::Entity)
        .order_by_asc(entities::PublicKeyCredential::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .find(|c| c.openssh_public_key == openssh_public_key)
        .map(|c| {
            StoredCredential::new(
                StoredCredentialKind::PublicKey,
                c.id,
                StoredCredentialFingerprint::of_stored_verifier(c.openssh_public_key.as_bytes()),
            )
        }))
}

impl DatabaseConfigProvider {
    pub fn new(
        db: &DatabaseConnection,
        post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
    ) -> Self {
        Self {
            db: db.clone(),
            post_quantum_policy,
        }
    }

    #[cfg(test)]
    pub(crate) fn without_policy(db: &DatabaseConnection) -> Self {
        Self::new(
            db,
            Arc::new(CachedParameter::new(db.clone(), |_| {
                Box::pin(async { Ok(PostQuantumPolicy::default()) })
            })),
        )
    }

    /// Apply the PQ policy to targets and return their Target::for_connection
    async fn connectable<C: FromIterator<Target>>(
        &self,
        targets: impl IntoIterator<Item = entities::Target::Model>,
    ) -> Result<C, WarpgateError> {
        let policy = self.post_quantum_policy.get().await?;
        targets
            .into_iter()
            .map(|target| connectable_target(target, &policy))
            .collect()
    }

    async fn ldap_crypto_level(&self) -> Result<warpgate_tls::TlsCryptoLevel, WarpgateError> {
        Ok(self
            .post_quantum_policy
            .get()
            .await?
            .service_level(PostQuantumService::Ldap))
    }

    async fn sync_ldap_ssh_keys(
        &self,
        db: &DatabaseConnection,
        user_id: UserId,
        ldap_server_id: Uuid,
        ldap_object_uuid: &Uuid,
    ) -> Result<(), WarpgateError> {
        // Fetch LDAP server config
        let ldap_server = entities::LdapServer::Entity::find_by_id(ldap_server_id)
            .one(db)
            .await?
            .ok_or_else(|| {
                warpgate_ldap::LdapError::InvalidConfiguration("LDAP server not found".to_string())
            })?;

        if !ldap_server.enabled {
            debug!(
                "LDAP server {} is disabled, skipping SSH key sync",
                ldap_server.name
            );
            return Ok(());
        }

        let ldap_config = ldap_server.ldap_config(self.ldap_crypto_level().await?)?;

        // Find user in LDAP by object UUID
        let ldap_user = warpgate_ldap::find_user_by_uuid(&ldap_config, ldap_object_uuid).await?;

        if ldap_user.is_none() {
            warn!(
                "LDAP user with UUID {} not found in server {}, withdrawing its SSH keys",
                ldap_object_uuid, ldap_server.name
            );
        }

        let SshKeySync {
            unchanged,
            added,
            removed,
        } = reconcile_ldap_ssh_keys(db, user_id, desired_ldap_ssh_keys(ldap_user.as_ref())?)
            .await?;

        info!(
            "Synced SSH keys from LDAP for {ldap_object_uuid}: {unchanged} unchanged, {added} added, {removed} removed",
        );

        Ok(())
    }

    async fn user_for_login(
        &self,
        user_id: UserId,
    ) -> Result<Option<entities::User::Model>, WarpgateError> {
        let user_model = entities::User::Entity::find_by_id(user_id)
            .one(&self.db)
            .await?;
        if user_model.is_none() {
            error!("Selected user not found: {user_id}");
        }
        Ok(user_model)
    }

    /// The user's SSO credentials that `identity` matches
    async fn match_sso(
        &self,
        user_id: UserId,
        provider: &str,
        identity: &SsoIdentity,
    ) -> Result<impl Iterator<Item = entities::SsoCredential::Model>, WarpgateError> {
        Ok(entities::SsoCredential::Entity::find()
            .filter(entities::SsoCredential::Column::UserId.eq(user_id))
            .filter(entities::SsoCredential::Entity::candidates(
                provider, identity,
            ))
            .order_by_asc(entities::SsoCredential::Column::Id)
            .all(&self.db)
            .await?
            .into_iter()
            .filter(move |cred| cred.holds_identity(provider, identity)))
    }

    async fn match_public_key(
        &self,
        user_model: &entities::User::Model,
        kind: &russh::keys::Algorithm,
        public_key_bytes: &[u8],
        key_sync: LdapKeySync,
    ) -> Result<Option<StoredCredential>, WarpgateError> {
        let db = &self.db;
        let openssh_public_key = format!("{kind} {}", BASE64.encode(public_key_bytes));
        debug!(
            username = &user_model.username[..],
            "Client key: {openssh_public_key}"
        );

        let ldap_link = user_model.ldap_server_id.zip(user_model.ldap_object_uuid);
        let mut matched = if ldap_link.is_some() && key_sync == LdapKeySync::Always {
            None
        } else {
            stored_public_key(db, user_model, &openssh_public_key).await?
        };
        if matched.is_none()
            && let Some((ldap_server_id, ldap_object_uuid)) = ldap_link
        {
            if let Err(e) = self
                .sync_ldap_ssh_keys(db, user_model.id, ldap_server_id, &ldap_object_uuid)
                .await
            {
                warn!(
                    "Failed to sync SSH keys from LDAP for user {}: {}",
                    user_model.username, e
                );
            }
            matched = stored_public_key(db, user_model, &openssh_public_key).await?;
        }
        Ok(matched)
    }

    /// `None`, with nothing created, if another credential at the provider has
    /// the subject of `credential`.
    async fn maybe_autocreate_sso_user(
        &self,
        db: &DatabaseConnection,
        credential: UserSsoCredential,
        preferred_username: String,
        default_credential_policy: Option<serde_json::Value>,
    ) -> Result<Option<AuthStateUserInfo>, WarpgateError> {
        // Check for LDAP servers with auto-linking enabled
        let ldap_servers: Vec<entities::LdapServer::Model> = entities::LdapServer::Entity::find()
            .filter(entities::LdapServer::Column::Enabled.eq(true))
            .filter(entities::LdapServer::Column::AutoLinkSsoUsers.eq(true))
            .all(db)
            .await?;

        let mut ldap_server_id = None;
        let mut ldap_object_uuid = None;

        let crypto_level = self.ldap_crypto_level().await?;
        for ldap_server in ldap_servers {
            let ldap_config = ldap_server.ldap_config(crypto_level).map_err(|e| {
                warn!(
                    "Failed to parse LDAP config for server {}: {}",
                    ldap_server.name, e
                );
                e
            })?;

            match warpgate_ldap::find_user_by_username(&ldap_config, &preferred_username).await {
                Ok(Some(ldap_user)) => {
                    info!(
                        "Found LDAP user for username {}: {:?}",
                        preferred_username, ldap_user.username
                    );
                    ldap_server_id = Some(ldap_server.id);
                    ldap_object_uuid = Some(ldap_user.object_uuid);
                    break;
                }
                Ok(None) => {
                    debug!(
                        "No LDAP user found with username {} in server {}",
                        preferred_username, ldap_server.name
                    );
                }
                Err(e) => {
                    warn!(
                        "Error searching for LDAP user in {}: {}",
                        ldap_server.name, e
                    );
                }
            }
        }

        if entities::User::Entity::username_taken(db, &preferred_username, None).await? {
            error!(
                "Cannot auto-create SSO user with username {preferred_username} because it already exists and does not have a matching SSO credential."
            );
            return Err(WarpgateError::NameTaken);
        }

        let default_credential_policy = if let Some(x) = default_credential_policy {
            x
        } else {
            let parameters = entities::Parameters::Entity::get(db).await?;
            serde_json::to_value(parameters.default_credential_policy()?)?
        };

        let values = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(preferred_username.clone()),
            description: Set("".into()),
            credential_policy: Set(default_credential_policy),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(ldap_server_id),
            ldap_object_uuid: Set(ldap_object_uuid),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        };
        let provider = credential.provider.clone();
        // One transaction: an account is not left without its credential
        let txn = entities::begin_write(db).await?;
        let user = LoginProtectionService::insert_new_user_in(&txn, values).await?;
        let default_roles = entities::Role::Entity::grant_default_roles(&txn, user.id).await?;
        let stored = entities::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            ..credential.into()
        }
        .insert(&txn)
        .await;
        if let Err(e) = stored {
            txn.rollback().await?;
            if crate::db::is_unique_violation(&e) {
                warn!(
                    username = %preferred_username,
                    ?provider,
                    "SSO sign-in refused, no account created: another credential at the provider has its subject, perhaps in another letter case"
                );
                return Ok(None);
            }
            return Err(e.into());
        }
        txn.commit().await?;

        if ldap_server_id.is_some() {
            info!(
                "Auto-created SSO user {} and linked to LDAP account",
                preferred_username
            );
        } else {
            info!(
                "Auto-created SSO user {} (no LDAP link)",
                preferred_username
            );
        }

        if !default_roles.is_empty() {
            info!(
                "Assigned default role(s) to auto-created SSO user {}: {:?}",
                preferred_username,
                default_roles
                    .iter()
                    .map(|role| &role.name)
                    .collect::<Vec<_>>()
            );
        }

        Ok(Some(AuthStateUserInfo {
            id: user.id,
            username: user.username,
        }))
    }
}

impl ConfigProvider for DatabaseConfigProvider {
    async fn list_users(&self) -> Result<Vec<User>, WarpgateError> {
        let db = &self.db;

        let users = entities::User::Entity::find()
            .order_by_asc(entities::User::Column::Username)
            .all(db)
            .await?;

        let users: Result<Vec<User>, _> = users.into_iter().map(TryInto::try_into).collect();

        users
    }

    async fn resolve_user(&self, username: &str) -> Result<Option<User>, WarpgateError> {
        entities::User::Entity::resolve_username(&self.db, username)
            .await?
            .map(TryInto::try_into)
            .transpose()
    }

    async fn list_targets(&self) -> Result<Vec<Target>, WarpgateError> {
        let db = &self.db;

        let targets = entities::Target::Entity::find()
            .order_by_asc(entities::Target::Column::Name)
            .all(db)
            .await?;

        self.connectable(targets).await
    }

    async fn get_target_by_name(&self, name: &str) -> Result<Option<Target>, WarpgateError> {
        let db = &self.db;

        let target = entities::Target::Entity::find()
            .filter(entities::Target::Column::Name.eq(name))
            .one(db)
            .await?;

        Ok(self.connectable::<Vec<_>>(target).await?.pop())
    }

    async fn get_target_by_id(&self, id: TargetId) -> Result<Option<Target>, WarpgateError> {
        let target = entities::Target::Entity::find_by_id(id)
            .one(&self.db)
            .await?;
        Ok(self.connectable::<Vec<_>>(target).await?.pop())
    }

    /// The target bound to `hostname`, its port included, in any letter case.
    /// A binding whose hostname another target shares (at any port) is
    /// refused with an error rather than served: such rows predate the admin
    /// API's check ([`warpgate_common::host_binding_conflict`]).
    async fn get_target_by_hostname(
        &self,
        hostname: &str,
    ) -> Result<Option<Target>, WarpgateError> {
        /// A row's `external_host` binding, if it has one.
        fn binding(target: &entities::Target::Model) -> Option<&str> {
            target
                .options
                .pointer("/http/external_host")
                .and_then(|value| value.as_str())
                .filter(|value| !value.is_empty())
        }

        let db = &self.db;

        let hostname_query = match db.get_database_backend() {
            DatabaseBackend::MySql => {
                Expr::cust("JSON_UNQUOTE(JSON_EXTRACT(options, '$.http.external_host'))")
            }
            DatabaseBackend::Postgres => Expr::cust(r"options->'http'->>'external_host'"),
            DatabaseBackend::Sqlite => Expr::cust(r"json_extract(options, '$.http.external_host')"),
            backend => {
                return Err(sea_orm::DbErr::Custom(format!(
                    "unsupported database backend: {backend:?}"
                ))
                .into());
            }
        };

        // Every bound target, so a shared hostname is seen whatever its port
        // or case; the match is picked out below.
        let bound = entities::Target::Entity::find()
            .filter(hostname_query.is_not_null())
            .all(db)
            .await?;

        let Some(target) = bound.iter().find(|target| {
            binding(target).is_some_and(|binding| binding.eq_ignore_ascii_case(hostname))
        }) else {
            return Ok(None);
        };

        let others = bound
            .iter()
            .filter(|other| other.id != target.id)
            .filter_map(|other| Some((other.name.as_str(), binding(other)?)));
        if let Some(conflict) = host_binding_conflict(hostname, None, others) {
            warn!(target = %target.name, %conflict, "Refusing a target's host binding");
            return Err(WarpgateError::InconsistentState(format!(
                "target {} is not served: {conflict}",
                target.name
            )));
        }

        Ok(self
            .connectable::<Vec<_>>(Some(target.clone()))
            .await?
            .pop())
    }

    async fn get_credential_policy(
        &self,
        user_id: UserId,
        supported_credential_types: &[CredentialKind],
    ) -> Result<Option<Box<dyn CredentialPolicy + Sync + Send>>, WarpgateError> {
        let db = &self.db;

        let Some(user_model) = self.user_for_login(user_id).await? else {
            return Ok(None);
        };

        let user = user_model.load_details(db).await?;

        let mut available_credential_types = user
            .credentials
            .iter()
            .map(UserAuthCredential::kind)
            .collect::<HashSet<_>>();
        available_credential_types.insert(CredentialKind::WebUserApproval);

        let supported_credential_types = supported_credential_types
            .iter()
            .copied()
            .collect::<HashSet<_>>()
            .intersection(&available_credential_types)
            .copied()
            .collect::<HashSet<_>>();

        // "Any single credential" policy should not include WebUserApproval
        // if other authentication methods are available because it could lead to user confusion
        let default_policy = Box::new(AnySingleCredentialPolicy {
            supported_credential_types: if supported_credential_types.len() > 1 {
                supported_credential_types
                    .iter()
                    .copied()
                    .filter(|x| x != &CredentialKind::WebUserApproval)
                    .collect()
            } else {
                supported_credential_types.clone()
            },
        }) as Box<dyn CredentialPolicy + Sync + Send>;

        let policy = if let Some(req) = user.credential_policy.clone() {
            let mut policy = PerProtocolCredentialPolicy {
                default: default_policy,
                protocols: HashMap::new(),
            };

            // Only HTTP performs an SSO exchange inline; no other protocol can
            // carry one on the wire, so there a required `Sso` is satisfied by
            // the in-browser approval flow instead. Keyed off the protocol
            // rather than a per-entry flag so the rule has one statement.
            let make_policy = |protocol: Protocol, required: Vec<CredentialKind>| {
                let required_credential_types = required
                    .into_iter()
                    .map(|kind| match (kind, protocol) {
                        (CredentialKind::Sso, Protocol::Http) => CredentialKind::Sso,
                        (CredentialKind::Sso, _) => CredentialKind::WebUserApproval,
                        (kind, _) => kind,
                    })
                    .collect();
                Box::new(AllCredentialsPolicy {
                    supported_credential_types: supported_credential_types.clone(),
                    required_credential_types,
                }) as Box<dyn CredentialPolicy + Sync + Send>
            };

            // Full destructuring so a new per-protocol config field can't be
            // silently left out of the policy map.
            let UserRequireCredentialsPolicy {
                http,
                kubernetes,
                ssh,
                mysql,
                postgres,
                vnc,
                rdp,
            } = req;

            for (protocol, required) in [
                (Protocol::Http, http),
                (Protocol::Kubernetes, kubernetes),
                (Protocol::Ssh, ssh),
                (Protocol::MySql, mysql),
                (Protocol::Postgres, postgres),
                (Protocol::Vnc, vnc),
                (Protocol::Rdp, rdp),
            ] {
                if let Some(required) = required {
                    policy
                        .protocols
                        .insert(protocol, make_policy(protocol, required));
                }
            }

            Box::new(policy) as Box<dyn CredentialPolicy + Sync + Send>
        } else {
            default_policy
        };

        let parameters = entities::Parameters::Entity::get(db).await?;
        let mfa_factors = parameters.mfa_required_factors(&user.credentials);
        if mfa_factors.is_empty() {
            Ok(Some(policy))
        } else {
            Ok(Some(Box::new(MfaEnforcementPolicy {
                inner: policy,
                required: mfa_factors,
            })))
        }
    }

    async fn user_for_sso_credential(
        &self,
        client_credential: &AuthCredential,
        preferred_username: Option<String>,
        sso_config: SsoProviderConfig,
    ) -> Result<Option<AuthStateUserInfo>, WarpgateError> {
        let db = &self.db;

        let AuthCredential::Sso {
            provider: client_provider,
            identity,
        } = client_credential
        else {
            return Ok(None);
        };

        let (mut found, others): (Vec<_>, Vec<_>) = entities::SsoCredential::Entity::find()
            .filter(entities::SsoCredential::Entity::candidates(
                client_provider,
                identity,
            ))
            .order_by_asc(entities::SsoCredential::Column::Id)
            .all(db)
            .await?
            .into_iter()
            .partition(|cred| cred.holds_identity(client_provider, identity));

        // No account is created either: the unique index compares the same
        // way as the lookup, so its credential could not be stored.
        if let (SsoIdentity::Subject { .. }, true, Some(other)) =
            (identity, found.is_empty(), others.first())
        {
            warn!(
                credential = %other.id,
                provider = %client_provider,
                "SSO sign-in refused: the credential found has a subject that differs from the sign-in's in letter case"
            );
            return Ok(None);
        }

        // None is chosen, not even one spelled exactly so, and no account is
        // created: the identity stands for an account already, only not for one.
        let users: HashSet<UserId> = found.iter().map(|cred| cred.user_id).collect();
        if users.len() > 1 {
            let users: Vec<_> = users.iter().map(ToString::to_string).collect();
            warn!(
                provider = %client_provider,
                login = %identity.matched_value(),
                ?users,
                "SSO sign-in refused: its e-mail fits the SSO credentials of several users. Remove it from all but one of them, or set `match_by: subject`"
            );
            return Ok(None);
        }

        if !found.is_empty() {
            let cred = found.swap_remove(0);
            let user = cred.find_related(entities::User::Entity).one(db).await?;

            if let Some(user) = user {
                // An account whose name fits another one too cannot sign in,
                // whatever the credential.
                if entities::User::Entity::resolve_username(db, &user.username)
                    .await?
                    .is_none()
                {
                    return Ok(None);
                }
                return Ok(Some(AuthStateUserInfo {
                    id: user.id,
                    username: user.username,
                }));
            }
        }

        if sso_config.auto_create_users {
            let Some(preferred_username) = preferred_username else {
                error!("The OIDC server did not provide a preferred_username claim for this user");
                return Ok(None);
            };
            // Somebody known by another e-mail does not get a second account
            if let SsoIdentity::Email { email, subject } = identity {
                let by_subject = SsoIdentity::Subject {
                    subject: subject.clone(),
                    email: None,
                };
                let holder = entities::SsoCredential::Entity::find()
                    .filter(entities::SsoCredential::Entity::candidates(
                        client_provider,
                        &by_subject,
                    ))
                    .all(db)
                    .await?
                    .into_iter()
                    .find(|cred| cred.holds_identity(client_provider, &by_subject));
                if let Some(holder) = holder {
                    warn!(
                        credential = %holder.id,
                        user = %holder.user_id,
                        provider = %client_provider,
                        login = %email,
                        "SSO sign-in refused, no account created: no credential has its e-mail, but this one has its subject. If the user's e-mail has changed at the provider, change it in the credential, or set `match_by: subject`"
                    );
                    return Ok(None);
                }
            }
            return self
                .maybe_autocreate_sso_user(
                    db,
                    UserSsoCredential {
                        email: identity.email().map(str::to_owned),
                        provider: Some(client_provider.clone()),
                        // Stored at once, by e-mail too: the account is made
                        // for this subject, and of two sign-ins at the same
                        // time the unique index lets only one create it
                        subject: Some(identity.subject().to_owned()),
                    },
                    preferred_username,
                    sso_config.default_credential_policy.clone(),
                )
                .await;
        }

        Ok(None)
    }

    async fn record_sso_subject(
        &self,
        user_id: UserId,
        login: &AuthCredential,
    ) -> Result<(), WarpgateError> {
        use entities::SsoCredential::{Column, Entity};

        let AuthCredential::Sso { provider, identity } = login else {
            return Ok(());
        };
        let SsoIdentity::Email { subject, .. } = identity else {
            return Ok(());
        };
        // A `sub` is unique per issuer only
        let own: Vec<_> = self
            .match_sso(user_id, provider, identity)
            .await?
            .filter(|cred| cred.provider.as_deref() == Some(provider))
            .collect();
        // The one that has it already, else one with room for it
        let Some(cred) = own
            .iter()
            .find(|cred| cred.subject.as_ref() == Some(subject))
            .or_else(|| own.iter().find(|cred| cred.subject.is_none()))
            .or(own.first())
        else {
            return Ok(());
        };
        match &cred.subject {
            Some(stored) if stored == subject => Ok(()),
            Some(stored) => {
                warn!(
                    credential = %cred.id,
                    "SSO login by e-mail has subject {subject}, but the credential has {stored}"
                );
                Ok(())
            }
            None => match Entity::update_many()
                .col_expr(Column::Subject, Expr::value(subject))
                .filter(Column::Id.eq(cred.id))
                .filter(Column::Subject.is_null())
                // Not if it was edited since it was read
                .filter(Column::Provider.eq(provider))
                .filter(Column::Email.eq(cred.email.as_deref()))
                .exec(&self.db)
                .await
            {
                Ok(_) => Ok(()),
                Err(e) if crate::db::is_unique_violation(&e) => {
                    warn!(
                        credential = %cred.id,
                        "Not recording SSO subject {subject}: another credential at {provider} has it"
                    );
                    Ok(())
                }
                Err(e) => Err(e.into()),
            },
        }
    }

    async fn validate_credential(
        &self,
        user_id: UserId,
        client_credential: &AuthCredential,
    ) -> Result<Option<StoredCredential>, WarpgateError> {
        let db = &self.db;

        let Some(user_model) = self.user_for_login(user_id).await? else {
            return Ok(None);
        };

        let matched: Option<StoredCredential> = match client_credential {
            AuthCredential::PublicKey {
                kind,
                public_key_bytes,
            } => {
                self.match_public_key(&user_model, kind, public_key_bytes, LdapKeySync::Always)
                    .await?
            }

            AuthCredential::Password(client_password) => user_model
                .find_related(entities::PasswordCredential::Entity)
                .order_by_asc(entities::PasswordCredential::Column::Id)
                .all(db)
                .await?
                .into_iter()
                .find(|c| {
                    verify_password_hash(client_password.expose_secret(), &c.argon_hash)
                        .unwrap_or_else(|e| {
                            error!(
                                username = &user_model.username[..],
                                "Error verifying password hash: {e}"
                            );
                            false
                        })
                })
                .map(|c| {
                    StoredCredential::new(
                        StoredCredentialKind::Password,
                        c.id,
                        // Fingerprint the hash, not the password
                        StoredCredentialFingerprint::of_stored_verifier(c.argon_hash.as_bytes()),
                    )
                }),

            AuthCredential::Otp(client_otp) => user_model
                .find_related(entities::OtpCredential::Entity)
                .order_by_asc(entities::OtpCredential::Column::Id)
                .all(db)
                .await?
                .into_iter()
                .find(|c| verify_totp(client_otp.expose_secret(), &c.secret_key.clone().into()))
                .map(|c| {
                    StoredCredential::new(
                        StoredCredentialKind::Totp,
                        c.id,
                        StoredCredentialFingerprint::of_stored_verifier(&c.secret_key),
                    )
                }),

            AuthCredential::Sso {
                provider: client_provider,
                identity,
            } => self
                .match_sso(user_id, client_provider, identity)
                .await?
                .next()
                .map(|c| {
                    StoredCredential::new(
                        StoredCredentialKind::Sso,
                        c.id,
                        // The stored row, so nothing the client supplied reaches
                        // the approval rows.
                        StoredCredentialFingerprint::of_stored_verifier(
                            &c.as_fingerprintable_bytes(identity),
                        ),
                    )
                }),

            _ => return Err(WarpgateError::InvalidCredentialType),
        };

        Ok(matched)
    }

    async fn validate_public_key_offer(
        &self,
        user_id: UserId,
        kind: &russh::keys::Algorithm,
        public_key_bytes: &[u8],
    ) -> Result<bool, WarpgateError> {
        let Some(user_model) = self.user_for_login(user_id).await? else {
            return Ok(false);
        };
        Ok(self
            .match_public_key(&user_model, kind, public_key_bytes, LdapKeySync::OnMiss)
            .await?
            .is_some())
    }

    async fn authorize_target_by_id(
        &self,
        user_id: UserId,
        target_id: TargetId,
    ) -> Result<bool, WarpgateError> {
        has_role_access(&self.db, user_id, target_id).await
    }

    async fn authorized_target_ids(
        &self,
        user_id: UserId,
    ) -> Result<HashSet<TargetId>, WarpgateError> {
        let query = active_role_assignment_query()
            .column((
                entities::TargetRoleAssignment::Entity,
                entities::TargetRoleAssignment::Column::TargetId,
            ))
            .distinct()
            .and_where(
                Expr::col((
                    entities::UserRoleAssignment::Entity,
                    entities::UserRoleAssignment::Column::UserId,
                ))
                .eq(user_id),
            )
            .to_owned();

        self.db
            .query_all(&query)
            .await?
            .iter()
            .map(|row| row.try_get_by_index(0))
            .collect::<Result<HashSet<TargetId>, _>>()
            .map_err(Into::into)
    }

    async fn apply_sso_role_mappings(
        &self,
        user: &AuthStateUserInfo,
        managed_role_names: Option<Vec<String>>,
        assigned_role_names: Vec<String>,
    ) -> Result<bool, WarpgateError> {
        let db = &self.db;
        let mut role_removed = false;
        let username = &user.username;

        let managed_role_names = match managed_role_names {
            Some(x) => x,
            None => entities::Role::Entity::find()
                .all(db)
                .await?
                .into_iter()
                .map(|x| x.name)
                .collect(),
        };

        for role_name in managed_role_names {
            let Some(role) = entities::Role::Entity::find()
                .filter(entities::Role::Column::Name.eq(role_name.clone()))
                .one(db)
                .await?
            else {
                warn!("SSO role mapping references non-existent role {role_name:?}, skipping");
                continue;
            };

            let assignment = entities::UserRoleAssignment::Entity::find_active()
                .filter(entities::UserRoleAssignment::Column::UserId.eq(user.id))
                .filter(entities::UserRoleAssignment::Column::RoleId.eq(role.id))
                .one(db)
                .await?;

            match (assignment, assigned_role_names.contains(&role_name)) {
                (None, true) => {
                    info!("Adding role {role_name} for user {username} (from SSO)");
                    entities::UserRoleAssignment::Entity::idempotent_grant(
                        db, user.id, role.id, None,
                    )
                    .await?;
                }
                (Some(assignment), false) => {
                    info!("Removing role {role_name} for user {username} (from SSO)");
                    let mut model: entities::UserRoleAssignment::ActiveModel = assignment.into();
                    model.revoked_at = Set(Some(OffsetDateTime::now_utc()));
                    model.update(db).await?;
                    role_removed = true;
                }
                _ => (),
            }
        }

        Ok(role_removed)
    }

    async fn apply_sso_admin_role_mappings(
        &self,
        user: &AuthStateUserInfo,
        managed_admin_role_names: Option<Vec<String>>,
        assigned_admin_role_names: Vec<String>,
    ) -> Result<(), WarpgateError> {
        let db = &self.db;
        let username = &user.username;

        let managed_admin_role_names = match managed_admin_role_names {
            Some(x) => x,
            None => entities::AdminRole::Entity::find()
                .all(db)
                .await?
                .into_iter()
                .map(|x| x.name)
                .collect(),
        };

        for role_name in managed_admin_role_names {
            let Some(role) = entities::AdminRole::Entity::find()
                .filter(entities::AdminRole::Column::Name.eq(role_name.clone()))
                .one(db)
                .await?
            else {
                warn!(
                    "SSO admin role mapping references non-existent admin role {role_name:?}, skipping"
                );
                continue;
            };

            let assignment = entities::UserAdminRoleAssignment::Entity::find()
                .filter(entities::UserAdminRoleAssignment::Column::UserId.eq(user.id))
                .filter(entities::UserAdminRoleAssignment::Column::AdminRoleId.eq(role.id))
                .one(db)
                .await?;

            match (assignment, assigned_admin_role_names.contains(&role_name)) {
                (None, true) => {
                    info!("Adding admin role {role_name} for user {username} (from SSO)");
                    let values = entities::UserAdminRoleAssignment::ActiveModel {
                        user_id: Set(user.id),
                        admin_role_id: Set(role.id),
                    };

                    values.insert(db).await?;
                }
                (Some(assignment), false) => {
                    info!("Removing admin role {role_name} for user {username} (from SSO)");
                    assignment.delete(db).await?;
                }
                _ => (),
            }
        }

        Ok(())
    }

    async fn update_public_key_last_used(
        &self,
        credential: Option<AuthCredential>,
    ) -> Result<(), WarpgateError> {
        let db = &self.db;

        let Some(AuthCredential::PublicKey {
            kind,
            public_key_bytes,
        }) = credential
        else {
            error!("Invalid or missing public key credential");
            return Err(WarpgateError::InvalidCredentialType);
        };

        // Encode public key and match it against the database
        let base64_bytes = data_encoding::BASE64.encode(&public_key_bytes);
        let openssh_public_key = format!("{kind} {base64_bytes}");

        debug!(
            "Attempting to update last_used for public key: {}",
            openssh_public_key
        );

        // Find the public key credential
        let public_key_credential = entities::PublicKeyCredential::Entity::find()
            .filter(
                entities::PublicKeyCredential::Column::OpensshPublicKey
                    .eq(openssh_public_key.clone()),
            )
            .one(db)
            .await?;

        let Some(public_key_credential) = public_key_credential else {
            warn!(
                "Public key not found in the database: {}",
                openssh_public_key
            );
            return Ok(()); // Gracefully return if the key is not found
        };

        // Update the `last_used` (last used) timestamp
        let mut active_model: entities::PublicKeyCredential::ActiveModel =
            public_key_credential.into();
        active_model.last_used = Set(Some(OffsetDateTime::now_utc()));

        active_model.update(db).await.map_err(|e| {
            error!("Failed to update last_used for public key: {:?}", e);
            WarpgateError::DatabaseError(e)
        })?;

        Ok(())
    }

    async fn validate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<ValidatedApiToken>, WarpgateError> {
        let db = &self.db;
        let Some(api_token) = entities::ApiToken::Entity::find()
            .filter(
                entities::ApiToken::Column::SecretHash
                    .eq(hash_secret(token))
                    .and(entities::ApiToken::Column::Expiry.gt(OffsetDateTime::now_utc())),
            )
            .one(db)
            .await?
        else {
            return Ok(None);
        };

        let Some(user) = api_token
            .find_related(entities::User::Entity)
            .one(db)
            .await?
        else {
            return Err(WarpgateError::InconsistentState(
                "No user matching the API token".into(),
            ));
        };

        Ok(Some(ValidatedApiToken {
            id: api_token.id,
            user: user.try_into()?,
        }))
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use tokio::sync::Mutex;
    use warpgate_common::auth::{
        AuthResult, AuthState, CredentialPolicyResponse, StoredCredentials,
    };
    use warpgate_common::helpers::hash::hash_password;
    use warpgate_common::{LoginRefusal, RoleId, UserSessionId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;
    use crate::approvals::tests::delivery::test_services;

    async fn user_with_password(db: &DatabaseConnection, username: &str, password: &str) -> UserId {
        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();

        entities::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            argon_hash: Set(hash_password(password)),
        }
        .insert(db)
        .await
        .unwrap();
        user.id
    }

    async fn user_with_key(db: &DatabaseConnection, key: &str) -> (UserId, Uuid) {
        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set("ldap-user".to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();

        let credential = entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            label: Set("from LDAP".to_owned()),
            date_added: Set(Some(OffsetDateTime::UNIX_EPOCH)),
            last_used: Set(Some(OffsetDateTime::UNIX_EPOCH)),
            last_sso_at: Set(None),
            openssh_public_key: Set(key.to_owned()),
        }
        .insert(db)
        .await
        .unwrap();

        (user.id, credential.id)
    }

    /// The sync runs on *every* public-key login. Replacing the rows wholesale
    /// would give a key a new id each time — and the id is what a remembered
    /// approval is keyed on — as well as resetting when the key was added and
    /// wiping when it was last used.
    #[tokio::test]
    async fn re_syncing_leaves_an_unchanged_key_alone() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let (user_id, credential_id) = user_with_key(&db, "ssh-ed25519 AAAAkept").await;

        let sync = reconcile_ldap_ssh_keys(
            &db,
            user_id,
            [
                "ssh-ed25519 AAAAkept".to_owned(),
                "ssh-ed25519 AAAAnew".to_owned(),
            ]
            .into_iter()
            .collect(),
        )
        .await
        .unwrap();
        assert_eq!((sync.unchanged, sync.added, sync.removed), (1, 1, 0));

        let kept = entities::PublicKeyCredential::Entity::find_by_id(credential_id)
            .one(&db)
            .await
            .unwrap()
            .expect("the unchanged key must keep its row, and so its identity");
        assert_eq!(kept.openssh_public_key, "ssh-ed25519 AAAAkept");
        assert_eq!(kept.date_added, Some(OffsetDateTime::UNIX_EPOCH));
        assert_eq!(
            kept.last_used,
            Some(OffsetDateTime::UNIX_EPOCH),
            "a re-sync must not forget when the key was last used",
        );
    }

    /// The other half: LDAP is the authority, so a key it stops listing goes.
    #[tokio::test]
    async fn re_syncing_removes_a_withdrawn_key() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let (user_id, credential_id) = user_with_key(&db, "ssh-ed25519 AAAAold").await;

        let sync = reconcile_ldap_ssh_keys(&db, user_id, HashSet::new())
            .await
            .unwrap();
        assert_eq!((sync.unchanged, sync.added, sync.removed), (0, 0, 1));
        assert!(
            entities::PublicKeyCredential::Entity::find_by_id(credential_id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Deprovisioning in the directory must withdraw the keys it granted.
    #[test]
    fn a_missing_ldap_user_has_no_desired_keys() {
        assert!(desired_ldap_ssh_keys(None).unwrap().is_empty());
    }

    async fn user_named(db: &DatabaseConnection, username: &str) -> UserId {
        entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap()
        .id
    }

    async fn add_key(db: &DatabaseConnection, user_id: UserId, key: &str) -> Uuid {
        entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            label: Set(String::new()),
            date_added: Set(None),
            last_used: Set(None),
            last_sso_at: Set(None),
            openssh_public_key: Set(key.to_owned()),
        }
        .insert(db)
        .await
        .unwrap()
        .id
    }

    /// What production actually compares: the digest the approval row carries,
    /// not the struct. A field missing from the encoding is invisible to `==`.
    fn identity_digest(credential: StoredCredential) -> String {
        StoredCredentials::new(vec![credential]).digest()
    }

    fn offered_key(key: &str) -> AuthCredential {
        let (kind, base64) = key.split_once(' ').unwrap();
        AuthCredential::PublicKey {
            kind: kind.parse().unwrap(),
            public_key_bytes: BASE64.decode(base64.as_bytes()).unwrap().into(),
        }
    }

    #[tokio::test]
    async fn a_loaded_target_is_held_to_the_post_quantum_policy() {
        use warpgate_common::{SshCryptoLevel, TargetOptions};
        use warpgate_tls::TlsCryptoLevel;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let add_target = async |name: &str, kind, options| {
            entities::Target::ActiveModel {
                id: Set(TargetId(Uuid::new_v4())),
                name: Set(name.into()),
                description: Set(String::new()),
                kind: Set(kind),
                options: Set(options),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap()
            .id
        };
        let id = add_target(
            "legacy-box",
            entities::Target::TargetKind::Ssh,
            serde_json::json!({"ssh": {"host": "h"}}),
        )
        .await;

        let policy = Arc::new(std::sync::Mutex::new(PostQuantumPolicy::default()));
        let provider = DatabaseConfigProvider::new(
            &db,
            Arc::new(CachedParameter::every(
                std::time::Duration::ZERO,
                db.clone(),
                {
                    let policy = policy.clone();
                    move |_| {
                        let policy = policy.lock().unwrap().clone();
                        Box::pin(async move { Ok(policy) })
                    }
                },
            )),
        );
        let level = |target: Option<Target>| match target.unwrap().options {
            TargetOptions::Ssh(options) => options.crypto_level,
            other => panic!("{other:?}"),
        };

        assert_eq!(
            level(provider.get_target_by_id(id).await.unwrap()),
            SshCryptoLevel::Modern
        );

        *policy.lock().unwrap() = PostQuantumPolicy {
            targets: [Protocol::Ssh].into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(
            level(provider.get_target_by_id(id).await.unwrap()),
            SshCryptoLevel::PostQuantumOnly
        );
        assert_eq!(
            level(provider.get_target_by_name("legacy-box").await.unwrap()),
            SshCryptoLevel::PostQuantumOnly
        );
        assert_eq!(
            level(provider.list_targets().await.unwrap().pop()),
            SshCryptoLevel::PostQuantumOnly
        );

        add_target(
            "app",
            entities::Target::TargetKind::Http,
            serde_json::json!({
                "http": {"url": "http://app.internal", "external_host": "app.example.com"},
            }),
        )
        .await;
        *policy.lock().unwrap() = PostQuantumPolicy {
            targets: [Protocol::Http].into_iter().collect(),
            ..Default::default()
        };
        let by_hostname = provider
            .get_target_by_hostname("app.example.com")
            .await
            .unwrap();
        match by_hostname.unwrap().options {
            TargetOptions::Http(options) => {
                assert_eq!(options.tls.crypto_level, TlsCryptoLevel::PostQuantumOnly);
            }
            other => panic!("{other:?}"),
        }
    }

    /// Two users may enrol the very same public key. Keyed on the material
    /// alone they would be one credential, and an approval remembered for one
    /// would be matched by the other.
    #[tokio::test]
    async fn one_key_enrolled_twice_is_two_credentials() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKp8kMhTHrJRfKPQD5vJ3vRZ0F3sZbXQ0m5vZ8xJvVQe";
        let alice = user_named(&db, "alice").await;
        let bob = user_named(&db, "bob").await;
        add_key(&db, alice, key).await;
        add_key(&db, bob, key).await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let offered = offered_key(key);
        let for_alice = provider.validate_credential(alice, &offered).await.unwrap();
        let for_bob = provider.validate_credential(bob, &offered).await.unwrap();

        let for_alice = for_alice.expect("alice's key is accepted");
        let for_bob = for_bob.expect("bob's key is accepted");
        assert_ne!(
            identity_digest(for_alice),
            identity_digest(for_bob),
            "the same key in two rows is two credentials",
        );
    }

    /// The admin endpoint replaces a key's material while keeping its row, so
    /// the id alone cannot notice a rotation — an approval remembered for the
    /// old key would carry over to whatever replaced it.
    #[tokio::test]
    async fn replacing_a_keys_material_in_place_changes_its_identity() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let old =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKp8kMhTHrJRfKPQD5vJ3vRZ0F3sZbXQ0m5vZ8xJvVQe";
        let new =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2vQ8kZ0F3sZbXQ0m5vZ8xJvVQeKp8kMhTHrJRfKPQD";
        let user_id = user_named(&db, "alice").await;
        let credential_id = add_key(&db, user_id, old).await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let before = provider
            .validate_credential(user_id, &offered_key(old))
            .await
            .unwrap()
            .expect("the enrolled key is accepted");

        // Exactly what `PUT .../public-keys/:id` does: same row, new material.
        entities::PublicKeyCredential::ActiveModel {
            id: Set(credential_id),
            openssh_public_key: Set(new.to_owned()),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();

        let after = provider
            .validate_credential(user_id, &offered_key(new))
            .await
            .unwrap()
            .expect("the replacement is accepted");

        assert_ne!(
            identity_digest(before),
            identity_digest(after),
            "a rotated key must not inherit the old key's remembered approvals",
        );
    }

    /// Re-hashing a password produces a different Argon2 string for the very
    /// same password. The identity must follow that stored string, so it
    /// changes — which is the only assertion that can tell a verifier taken
    /// from the stored side from one taken from the client's submission.
    ///
    /// It matters because the submitted password must never be digested into
    /// an approval row: that would place a cheap second representation of a
    /// live password beside the Argon2 hash meant to protect it.
    #[tokio::test]
    async fn rehashing_a_password_changes_its_identity() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let alice = user_with_password(&db, "alice", "same-password").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let submitted = AuthCredential::Password("same-password".to_string().into());
        let before = provider
            .validate_credential(alice, &submitted)
            .await
            .unwrap()
            .expect("the password is accepted");

        // Same row, same password, freshly hashed — so only the stored string
        // differs.
        let stored = entities::PasswordCredential::Entity::find()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        entities::PasswordCredential::ActiveModel {
            id: Set(stored.id),
            argon_hash: Set(hash_password("same-password")),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();

        let after = provider
            .validate_credential(alice, &submitted)
            .await
            .unwrap()
            .expect("the password is still accepted");

        assert_ne!(
            identity_digest(before),
            identity_digest(after),
            "the identity must follow the stored hash, not the submitted password",
        );
    }

    /// The fingerprint an accepted password produces must follow the *stored*
    /// credential, not the password itself.
    ///
    /// Two accounts sharing a password are two different stored rows, so they
    /// must not share an identity.
    ///
    /// Note this alone does *not* prove the identity avoids the submitted
    /// password — the two rows differ by id whatever the verifier is derived
    /// from. `rehashing_a_password_changes_its_identity` is what pins that.
    #[tokio::test]
    async fn a_password_is_identified_by_its_stored_row() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let alice_id = user_with_password(&db, "alice", "same-password").await;
        let bob_id = user_with_password(&db, "bob", "same-password").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let submitted = AuthCredential::Password("same-password".to_string().into());

        let alice = provider
            .validate_credential(alice_id, &submitted)
            .await
            .unwrap()
            .expect("the password should be accepted");
        let bob = provider
            .validate_credential(bob_id, &submitted)
            .await
            .unwrap()
            .expect("the password should be accepted");

        assert_ne!(
            identity_digest(alice),
            identity_digest(bob),
            "one password must not identify two stored credentials",
        );
        assert_eq!(
            alice,
            provider
                .validate_credential(alice_id, &submitted)
                .await
                .unwrap()
                .unwrap(),
            "the same stored credential must stay recognisable, or no approval could be remembered",
        );
        assert_eq!(
            provider
                .validate_credential(
                    alice_id,
                    &AuthCredential::Password("wrong".to_string().into())
                )
                .await
                .unwrap(),
            None,
        );
    }

    async fn sso_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    async fn user_with_sso(
        db: &DatabaseConnection,
        username: &str,
        provider: Option<&str>,
        email: &str,
        subject: Option<&str>,
    ) -> Result<entities::SsoCredential::Model, sea_orm::DbErr> {
        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        entities::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            provider: Set(provider.map(str::to_owned)),
            email: Set(Some(email.to_owned())),
            subject: Set(subject.map(str::to_owned)),
        }
        .insert(db)
        .await
    }

    fn by_email(provider: &str, email: &str, subject: &str) -> AuthCredential {
        AuthCredential::Sso {
            provider: provider.to_owned(),
            identity: SsoIdentity::Email {
                email: email.to_owned(),
                subject: subject.to_owned(),
            },
        }
    }

    fn by_subject(provider: &str, subject: &str) -> AuthCredential {
        AuthCredential::Sso {
            provider: provider.to_owned(),
            identity: SsoIdentity::Subject {
                subject: subject.to_owned(),
                email: None,
            },
        }
    }

    async fn lookup(db: &DatabaseConnection, login: &AuthCredential) -> Option<String> {
        let config = serde_json::from_value(serde_json::json!({
            "name": "keycloak",
            "provider": {
                "type": "custom",
                "client_id": "warpgate",
                "client_secret": "secret",
                "issuer_url": "https://id.example",
                "scopes": ["openid"],
            },
        }))
        .unwrap();
        DatabaseConfigProvider::without_policy(db)
            .user_for_sso_credential(login, None, config)
            .await
            .unwrap()
            .map(|user| user.username)
    }

    async fn assert_lookups(db: &DatabaseConnection, cases: &[(AuthCredential, Option<&str>)]) {
        for (login, expected) in cases {
            assert_eq!(lookup(db, login).await.as_deref(), *expected, "{login:?}");
        }
    }

    #[test]
    fn match_by_defaults_to_email() {
        let cfg: SsoProviderConfig = serde_json::from_value(serde_json::json!({
            "name": "keycloak",
            "provider": { "type": "custom", "client_id": "w", "client_secret": "s", "issuer_url": "https://id.example", "scopes": ["openid"] },
        }))
        .unwrap();
        assert_eq!(cfg.match_by, warpgate_sso::SsoMatchBy::Email);
    }

    #[tokio::test]
    async fn sso_match_by_email_ignores_the_subject() {
        let db = sso_db().await;
        user_with_sso(
            &db,
            "alice",
            Some("keycloak"),
            "alice@example",
            Some("sub-alice"),
        )
        .await
        .unwrap();
        user_with_sso(&db, "bob", None, "bob@example", None)
            .await
            .unwrap();

        assert_lookups(
            &db,
            &[
                (
                    by_email("keycloak", "alice@example", "another-sub"),
                    Some("alice"),
                ),
                (by_email("keycloak", "alice@new.example", "sub-alice"), None),
                (by_email("keycloak", "bob@example", "sub-bob"), Some("bob")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn sso_match_by_subject_uses_only_provider_and_subject() {
        let db = sso_db().await;
        user_with_sso(
            &db,
            "alice",
            Some("keycloak"),
            "alice@example",
            Some("sub-alice"),
        )
        .await
        .unwrap();
        user_with_sso(&db, "carol", None, "carol@example", Some("sub-carol"))
            .await
            .unwrap();

        assert_lookups(
            &db,
            &[
                (by_subject("keycloak", "sub-alice"), Some("alice")),
                (by_subject("keycloak", "someone-else"), None),
                (by_subject("other-idp", "sub-alice"), None),
                (by_subject("keycloak", "sub-carol"), None),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn an_accepted_sso_email_login_records_the_subject() {
        let db = sso_db().await;
        let alice = user_with_sso(&db, "alice", Some("keycloak"), "alice@example", None)
            .await
            .unwrap();
        let bob = user_with_sso(&db, "bob", None, "bob@example", None)
            .await
            .unwrap();
        let alice_login = by_email("keycloak", "Alice@example", "sub-alice");
        let bob_login = by_email("keycloak", "bob@example", "sub-bob");

        // Finding the account is not yet an accepted sign-in
        assert_lookups(
            &db,
            &[
                (alice_login.clone(), Some("alice")),
                (by_subject("keycloak", "sub-alice"), None),
                (bob_login.clone(), Some("bob")),
            ],
        )
        .await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        for (user_id, login) in [(alice.user_id, &alice_login), (bob.user_id, &bob_login)] {
            provider.record_sso_subject(user_id, login).await.unwrap();
        }
        assert_lookups(
            &db,
            &[
                (by_subject("keycloak", "sub-alice"), Some("alice")),
                // Bob's credential names no provider
                (by_subject("keycloak", "sub-bob"), None),
            ],
        )
        .await;
    }

    /// Whichever of the two rows the database returns first, and also for the
    /// one spelled exactly so.
    #[tokio::test]
    async fn an_sso_email_of_two_users_signs_in_neither_and_creates_no_account() {
        for (first, second) in [
            ("alice@example.com", "alice@example.com"),
            ("alice@example.com", "Alice@Example.com"),
        ] {
            let db = sso_db().await;
            user_with_sso(&db, "alice", Some("idp"), first, None)
                .await
                .unwrap();
            user_with_sso(&db, "other", None, second, None)
                .await
                .unwrap();
            for sent in [first, second] {
                let user = DatabaseConfigProvider::without_policy(&db)
                    .user_for_sso_credential(
                        &by_email("idp", sent, "sub-new"),
                        Some("newcomer".into()),
                        sso_provider(true),
                    )
                    .await
                    .unwrap();
                assert!(user.is_none(), "{sent:?} of {first:?} and {second:?}");
            }
            let users = entities::User::Entity::find().all(&db).await.unwrap();
            assert!(users.iter().all(|user| user.username != "newcomer"));
        }
    }

    #[tokio::test]
    async fn an_sso_email_is_matched_in_any_ascii_case_and_never_by_a_look_alike() {
        let db = sso_db().await;
        user_with_sso(&db, "alice", Some("keycloak"), "Alice@example", None)
            .await
            .unwrap();
        assert_lookups(
            &db,
            &[
                (by_email("keycloak", "alice@Example", "1"), Some("alice")),
                (by_email("keycloak", "alicé@example", "1"), None),
                (by_email("other", "alice@example", "1"), None),
            ],
        )
        .await;
    }

    /// The rows hold what `LOWER()` of other databases and locales makes of the
    /// address signed in with; SQLite's leaves non-ASCII letters alone.
    #[tokio::test]
    async fn sso_email_candidates_are_few_and_never_too_few() {
        let db = sso_db().await;
        for n in 0..5 {
            user_with_sso(&db, &format!("u{n}"), None, &format!("u{n}@example"), None)
                .await
                .unwrap();
        }
        for (n, (sent, lowered)) in [
            ("ALICE@example", "alice@example"),
            ("ALICE@example", "al\u{131}ce@example"),
            ("\u{c9}mile@example", "\u{e9}mile@example"),
            ("\u{c9}mile@example", "\u{c9}mile@example"),
            ("\u{130}pek@example", "i\u{307}pek@example"),
            ("J\u{301}@example", "j\u{307}\u{301}@example"),
            ("50%@example", "50%@example"),
            ("a_b@example", "a_b@example"),
            ("a!b\\c@example", "a!b\\c@example"),
        ]
        .into_iter()
        .enumerate()
        {
            let row = user_with_sso(&db, &format!("tricky{n}"), Some("idp"), lowered, None)
                .await
                .unwrap();
            let AuthCredential::Sso { identity, .. } = by_email("idp", sent, "1") else {
                unreachable!()
            };
            let found = entities::SsoCredential::Entity::find()
                .filter(entities::SsoCredential::Entity::candidates(
                    "idp", &identity,
                ))
                .all(&db)
                .await
                .unwrap();
            assert_eq!(found, [row.clone()], "{sent:?} and {lowered:?}");
            row.delete(&db).await.unwrap();
        }
        // `%` and `_` of an address stand for themselves
        for (sent, other) in [
            ("50%@example", "501@example"),
            ("a_b@example", "axb@example"),
        ] {
            user_with_sso(&db, other, None, other, None).await.unwrap();
            let AuthCredential::Sso { identity, .. } = by_email("idp", sent, "1") else {
                unreachable!()
            };
            let found = entities::SsoCredential::Entity::find()
                .filter(entities::SsoCredential::Entity::candidates(
                    "idp", &identity,
                ))
                .all(&db)
                .await
                .unwrap();
            assert_eq!(found, [], "{sent:?} and {other:?}");
        }
    }

    /// The credential without a provider has the lower id, and so has the one
    /// whose subject is another.
    #[tokio::test]
    async fn an_sso_subject_goes_to_the_credential_with_room_for_it() {
        for first in [(None, None), (Some("idp"), Some("sub-old"))] {
            let db = sso_db().await;
            let id = user_named(&db, "alice").await;
            for (n, (provider, subject)) in [first, (Some("idp"), None)].into_iter().enumerate() {
                entities::SsoCredential::ActiveModel {
                    id: Set(Uuid::from_u128(n as u128 + 1)),
                    user_id: Set(id),
                    provider: Set(provider.map(str::to_owned)),
                    email: Set(Some("alice@example".into())),
                    subject: Set(subject.map(str::to_owned)),
                }
                .insert(&db)
                .await
                .unwrap();
            }
            DatabaseConfigProvider::without_policy(&db)
                .record_sso_subject(id, &by_email("idp", "alice@example", "sub-alice"))
                .await
                .unwrap();
            let subjects: Vec<_> = entities::SsoCredential::Entity::find()
                .order_by_asc(entities::SsoCredential::Column::Id)
                .all(&db)
                .await
                .unwrap()
                .into_iter()
                .map(|cred| cred.subject)
                .collect();
            assert_eq!(
                subjects,
                [first.1.map(str::to_owned), Some("sub-alice".into())],
                "{first:?}"
            );
        }
    }

    async fn usernames(db: &DatabaseConnection) -> Vec<String> {
        entities::User::Entity::find()
            .order_by_asc(entities::User::Column::Username)
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|user| user.username)
            .collect()
    }

    /// Her e-mail has changed at the provider, and perhaps her user name.
    #[tokio::test]
    async fn sso_creates_no_second_account_for_a_known_subject() {
        let db = sso_db().await;
        user_with_sso(&db, "alice", Some("idp"), "alice@example", Some("sub"))
            .await
            .unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);
        let sign_in = |subject: &'static str, username: &'static str| {
            let provider = &provider;
            async move {
                provider
                    .user_for_sso_credential(
                        &by_email("idp", "smith@example", subject),
                        Some(username.into()),
                        sso_provider(true),
                    )
                    .await
                    .unwrap()
            }
        };
        // Refused before the name is looked at, which she may have kept
        for username in ["smith", "alice"] {
            assert!(sign_in("sub", username).await.is_none(), "{username}");
            assert_eq!(usernames(&db).await, ["alice"]);
        }

        // Another subject, if only in letter case, is somebody else
        assert_eq!(sign_in("Sub", "smith").await.unwrap().username, "smith");
    }

    /// Two sign-ins of one new person at the same time, both past the look for
    /// the subject.
    #[tokio::test]
    async fn sso_creates_one_account_for_one_subject() {
        let db = sso_db().await;
        entities::Role::ActiveModel {
            id: Set(RoleId(Uuid::new_v4())),
            name: Set("everybody".into()),
            description: Set(String::new()),
            is_default: Set(true),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let first = DatabaseConfigProvider::without_policy(&db)
            .user_for_sso_credential(
                &by_email("idp", "alice@example", "sub"),
                Some("alice".into()),
                sso_provider(true),
            )
            .await
            .unwrap();
        assert!(first.is_some());
        let second = DatabaseConfigProvider::without_policy(&db)
            .maybe_autocreate_sso_user(
                &db,
                UserSsoCredential {
                    provider: Some("idp".into()),
                    email: Some("smith@example".into()),
                    subject: Some("sub".into()),
                },
                "smith".into(),
                None,
            )
            .await
            .unwrap();
        assert!(second.is_none());
        assert_eq!(usernames(&db).await, ["alice"]);
        let grants = entities::UserRoleAssignment::Entity::find()
            .all(&db)
            .await
            .unwrap();
        assert_eq!(grants.len(), 1);
    }

    #[tokio::test]
    async fn sso_subject_is_unique_per_provider() {
        let db = sso_db().await;
        for (user, provider) in [
            ("a", Some("keycloak")),
            ("b", Some("other")),
            ("c", None),
            ("d", None),
        ] {
            user_with_sso(&db, user, provider, "", Some("sub"))
                .await
                .unwrap();
        }
        let err = user_with_sso(&db, "e", Some("keycloak"), "", Some("sub"))
            .await
            .unwrap_err();
        assert!(crate::db::is_unique_violation(&err), "{err:?}");
    }

    #[tokio::test]
    async fn sso_validate_credential_follows_match_by() {
        let db = sso_db().await;
        let credential = user_with_sso(
            &db,
            "alice",
            Some("keycloak"),
            "alice@example",
            Some("sub-alice"),
        )
        .await
        .unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);
        for (login, valid) in [
            (by_subject("keycloak", "sub-alice"), true),
            (by_subject("keycloak", "other"), false),
            (by_email("keycloak", "alice@example", "other"), true),
            (
                by_email("keycloak", "alice@new.example", "sub-alice"),
                false,
            ),
        ] {
            let result = provider
                .validate_credential(credential.user_id, &login)
                .await
                .unwrap();
            assert_eq!(result.is_some(), valid, "{login:?}");
        }
    }

    #[tokio::test]
    async fn default_postgres_policy_offers_web_approval_only_without_a_password() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let sso_only = user_named(&db, "sso-only").await;
        let has_password = user_with_password(&db, "has-password", "password").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        for (username, user_id, expected) in [
            ("sso-only", sso_only, CredentialKind::WebUserApproval),
            ("has-password", has_password, CredentialKind::Password),
        ] {
            let policy = provider
                .get_credential_policy(
                    user_id,
                    &[CredentialKind::Password, CredentialKind::WebUserApproval],
                )
                .await
                .unwrap()
                .expect("the user must have a credential policy");

            let CredentialPolicyResponse::Need(needed) =
                policy.is_sufficient(Protocol::Postgres, &HashSet::new())
            else {
                panic!("expected Need for {username}");
            };
            assert_eq!(needed, [expected].into_iter().collect(), "user: {username}");
        }
    }

    const KEYS: [&str; 2] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKp8kMhTHrJRfKPQD5vJ3vRZ0F3sZbXQ0m5vZ8xJvVQe",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2vQ8kZ0F3sZbXQ0m5vZ8xJvVQeKp8kMhTHrJRfKPQD",
    ];

    /// Names that are one name in different case, in both creation orders.
    const PAIRS: [[&str; 2]; 4] = [
        ["alice", "Alice"],
        ["Alice", "alice"],
        ["émile", "Émile"],
        ["Émile", "émile"],
    ];

    fn password(value: &str) -> AuthCredential {
        AuthCredential::Password(value.to_string().into())
    }

    /// Signs in as `username` with one credential, as every protocol does. The
    /// account signed in to, or `None` for a refused credential.
    async fn sign_in(
        services: &crate::Services,
        username: &str,
        credential: AuthCredential,
    ) -> Result<Option<UserId>, WarpgateError> {
        let state = services
            .create_auth_state(
                &UserSessionId(Uuid::new_v4()),
                username,
                Protocol::Ssh,
                "",
                &[CredentialKind::Password, CredentialKind::PublicKey],
                None,
                None,
            )
            .await?;
        let outcome = crate::auth::submit_credential(
            &mut *state.lock().await,
            credential,
            services.config_provider.as_ref(),
            &services.login_protection,
        )
        .await?;
        Ok(outcome.into_accepted().ok().map(|user| user.id))
    }

    #[tokio::test]
    async fn a_name_that_fits_two_accounts_signs_in_to_neither() {
        for pair in PAIRS {
            let db = sso_db().await;
            for (name, key) in pair.into_iter().zip(KEYS) {
                let id = user_with_password(&db, name, &format!("password of {name}")).await;
                add_key(&db, id, key).await;
            }
            let services = test_services(&db).await;

            for typed in pair {
                for (owner, key) in pair.into_iter().zip(KEYS) {
                    for credential in [password(&format!("password of {owner}")), offered_key(key)]
                    {
                        let result = sign_in(&services, typed, credential).await;
                        // The same answer as for a name nobody has.
                        assert!(
                            matches!(&result, Err(WarpgateError::UserNotFound(name)) if name == typed),
                            "{typed:?} with a credential of {owner:?}: {result:?}"
                        );
                    }
                }
            }
        }
    }

    /// A credential that names its account by id, such as an API token, still
    /// gets an auth state for an account whose name fits two.
    #[tokio::test]
    async fn an_account_known_by_id_needs_no_name_of_its_own() {
        let db = sso_db().await;
        let id = user_with_password(&db, "Émile", "one").await;
        user_with_password(&db, "émile", "other").await;
        let services = test_services(&db).await;
        let user = entities::User::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();

        let state = services
            .create_auth_state_for_user(
                &UserSessionId(Uuid::new_v4()),
                &user.try_into().unwrap(),
                Protocol::Kubernetes,
                "cluster",
                &[CredentialKind::WebUserApproval],
                None,
            )
            .await
            .unwrap();
        assert_eq!(state.lock().await.user_info().id, id);
    }

    #[tokio::test]
    async fn a_single_account_signs_in_under_any_spelling() {
        for (name, spellings) in [
            ("Alice", ["Alice", "alice", "ALICE"]),
            ("Émile", ["Émile", "émile", "ÉMILE"]),
        ] {
            let db = sso_db().await;
            let id = user_with_password(&db, name, "right").await;
            add_key(&db, id, KEYS[0]).await;
            // Not the same name: the accent makes another letter.
            user_with_password(&db, "emile", "other").await;
            let services = test_services(&db).await;

            for typed in spellings {
                for credential in [password("right"), offered_key(KEYS[0])] {
                    assert_eq!(
                        sign_in(&services, typed, credential).await.unwrap(),
                        Some(id),
                        "{typed:?}"
                    );
                }
                for credential in [password("other"), offered_key(KEYS[1])] {
                    assert_eq!(
                        sign_in(&services, typed, credential).await.unwrap(),
                        None,
                        "{typed:?}"
                    );
                }
            }
        }
    }

    fn sso_provider(auto_create_users: bool) -> SsoProviderConfig {
        serde_json::from_value(serde_json::json!({
            "name": "idp",
            "provider": {
                "type": "custom",
                "client_id": "client",
                "client_secret": "unused",
                "issuer_url": "https://idp.example.com",
                "scopes": [],
                "role_mappings": null,
                "admin_role_mappings": null,
                "roles_claim": null,
                "admin_roles_claim": null,
            },
            "return_domain_whitelist": null,
            "auto_create_users": auto_create_users,
        }))
        .unwrap()
    }

    async fn add_sso(db: &DatabaseConnection, user_id: UserId, email: &str) {
        entities::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            provider: Set(Some("idp".into())),
            email: Set(Some(email.to_owned())),
            subject: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// An SSO sign-in resolves one account by its credential, refuses it if
    /// its name fits another too, and maps roles by the account's id.
    #[tokio::test]
    async fn sso_goes_by_the_account_of_the_credential() {
        for pair in PAIRS {
            let db = sso_db().await;
            let first = user_named(&db, pair[0]).await;
            add_sso(&db, first, "first@example.com").await;
            let provider = DatabaseConfigProvider::without_policy(&db);
            let credential = by_email("idp", "first@example.com", "sub-first");
            let resolve =
                || provider.user_for_sso_credential(&credential, None, sso_provider(false));

            let user = resolve().await.unwrap().expect("the only account so named");
            assert_eq!((user.id, user.username.as_str()), (first, pair[0]));

            let second = user_named(&db, pair[1]).await;
            assert!(resolve().await.unwrap().is_none(), "{pair:?}");

            let role_id = RoleId(Uuid::new_v4());
            entities::Role::ActiveModel {
                id: Set(role_id),
                name: Set("ops".into()),
                description: Set(String::new()),
                is_default: Set(false),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            for (id, username) in [(first, pair[0]), (second, pair[1])] {
                let user = AuthStateUserInfo {
                    id,
                    username: username.into(),
                };
                provider
                    .apply_sso_role_mappings(&user, None, vec!["ops".into()])
                    .await
                    .unwrap();
                let holders: Vec<UserId> = entities::UserRoleAssignment::Entity::find_active()
                    .all(&db)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|assignment| assignment.user_id)
                    .collect();
                assert_eq!(holders, [id], "{pair:?}");
                assert!(
                    provider
                        .apply_sso_role_mappings(&user, None, vec![])
                        .await
                        .unwrap()
                );
            }
        }
    }

    #[tokio::test]
    async fn sso_does_not_create_an_account_whose_name_is_taken() {
        for [existing, preferred] in PAIRS {
            let db = sso_db().await;
            user_named(&db, existing).await;
            let result = DatabaseConfigProvider::without_policy(&db)
                .user_for_sso_credential(
                    &by_email("idp", "new@example.com", "sub-new"),
                    Some(preferred.into()),
                    sso_provider(true),
                )
                .await;
            assert!(
                matches!(result, Err(WarpgateError::NameTaken)),
                "{preferred:?} next to {existing:?}"
            );
        }
    }

    /// An account SSO creates does not start with what was counted under its
    /// name before.
    #[tokio::test]
    async fn sso_creates_an_account_without_old_failed_attempts() {
        let db = sso_db().await;
        entities::FailedLoginAttempt::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set("carol".into()),
            remote_ip: Set("192.0.2.1".into()),
            protocol: Set("HTTP".into()),
            credential_type: Set("password".into()),
            timestamp: Set(OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();
        let user = DatabaseConfigProvider::without_policy(&db)
            .user_for_sso_credential(
                &by_email("idp", "carol@example.com", "sub-carol"),
                Some("Carol".into()),
                sso_provider(true),
            )
            .await
            .unwrap()
            .expect("the account is created");
        assert_eq!(user.username, "Carol");
        assert!(
            entities::FailedLoginAttempt::Entity::find()
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A sign-in in progress meets the lockout of its account, also when the
    /// account has another name by then.
    #[tokio::test]
    async fn a_sign_in_of_a_renamed_account_meets_its_lockout() {
        let db = sso_db().await;
        let id = user_with_password(&db, "alice", "right").await;
        let services = test_services(&db).await;
        let mut params: entities::Parameters::ActiveModel =
            entities::Parameters::Entity::get(&db).await.unwrap().into();
        params.login_protection_enabled = Set(true);
        params.update(&db).await.unwrap();
        let state = services
            .create_auth_state(
                &UserSessionId(Uuid::new_v4()),
                "alice",
                Protocol::Ssh,
                "",
                &[CredentialKind::Password],
                None,
                None,
            )
            .await
            .unwrap();

        entities::User::ActiveModel {
            id: Set(id),
            username: Set("carol".into()),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        entities::UserLockout::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set("carol".into()),
            locked_at: Set(OffsetDateTime::now_utc()),
            expires_at: Set(None),
            reason: Set("test".into()),
            failed_attempt_count: Set(3),
        }
        .insert(&db)
        .await
        .unwrap();

        let outcome = crate::auth::submit_credential(
            &mut *state.lock().await,
            password("right"),
            services.config_provider.as_ref(),
            &services.login_protection,
        )
        .await;
        assert!(
            matches!(
                outcome,
                Err(WarpgateError::LoginRefused(LoginRefusal::UserLocked))
            ),
            "{outcome:?}"
        );
    }

    /// A database that can be read but takes no failed attempt: whoever tries
    /// passwords gets no second one on the same sign-in, and a name nobody has
    /// is answered as one somebody has.
    #[tokio::test]
    async fn a_failed_attempt_that_cannot_be_counted_ends_the_sign_in() {
        let db = sso_db().await;
        user_with_password(&db, "alice", "right").await;
        let services = test_services(&db).await;
        let start = async |username: &str| {
            services
                .create_auth_state(
                    &UserSessionId(Uuid::new_v4()),
                    username,
                    Protocol::Ssh,
                    "",
                    &[CredentialKind::Password],
                    Some("192.0.2.1".parse().unwrap()),
                    Some("password"),
                )
                .await
        };
        let submit = async |state: &Arc<Mutex<AuthState>>, value: &str| {
            crate::auth::submit_credential(
                &mut *state.lock().await,
                password(value),
                services.config_provider.as_ref(),
                &services.login_protection,
            )
            .await
        };
        db.execute_unprepared(
            "CREATE TRIGGER fail_count BEFORE INSERT ON failed_login_attempts \
             BEGIN SELECT RAISE(ABORT, 'not counted'); END",
        )
        .await
        .unwrap();

        let state = start("alice").await.unwrap();
        let refused = submit(&state, "wrong").await;
        assert!(
            matches!(refused, Err(WarpgateError::DatabaseError(_))),
            "{refused:?}"
        );
        assert!(matches!(state.lock().await.verify(), AuthResult::Rejected));
        let _ = submit(&state, "right").await;
        assert!(matches!(state.lock().await.verify(), AuthResult::Rejected));

        let unknown = start("nobody").await.map(|_| ());
        assert!(
            matches!(unknown, Err(WarpgateError::DatabaseError(_))),
            "{unknown:?}"
        );

        // Nothing has to be counted for a right password.
        let state = start("alice").await.unwrap();
        assert!(submit(&state, "right").await.unwrap().is_valid());
    }

    async fn bound_target(db: &DatabaseConnection, name: &str, external_host: &str) {
        entities::Target::ActiveModel {
            id: Set(TargetId(Uuid::new_v4())),
            name: Set(name.to_owned()),
            description: Set(String::new()),
            kind: Set(entities::Target::TargetKind::Http),
            options: Set(serde_json::json!({
                "http": { "url": "http://127.0.0.1:1", "external_host": external_host }
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// A stored binding whose hostname another target shares, at any port or
    /// in any case, is refused at lookup rather than one row being served.
    #[tokio::test]
    async fn a_shared_hostname_is_refused_at_lookup() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        bound_target(&db, "alone", "alone.example.com:3000").await;
        bound_target(&db, "a", "shared.example.com:3000").await;
        bound_target(&db, "b", "SHARED.example.com:8080").await;
        let provider = DatabaseConfigProvider::without_policy(&db);

        let alone = provider
            .get_target_by_hostname("alone.example.com:3000")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(alone.name, "alone");
        // The host as a client may spell it; another port is another binding.
        assert!(
            provider
                .get_target_by_hostname("ALONE.example.com:3000")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            provider
                .get_target_by_hostname("alone.example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            provider
                .get_target_by_hostname("nothing.example.com")
                .await
                .unwrap()
                .is_none()
        );
        for host in [
            "shared.example.com:3000",
            "SHARED.example.com:8080",
            "shared.example.com:8080",
        ] {
            assert!(
                matches!(
                    provider.get_target_by_hostname(host).await,
                    Err(WarpgateError::InconsistentState(_))
                ),
                "{host}"
            );
        }
    }
}
