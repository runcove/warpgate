use std::collections::{BTreeMap, HashSet};

use sea_orm::prelude::Expr;
use sea_orm::sea_query::{Alias, ExprTrait, Func, IntoCondition, SimpleExpr};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    ModelTrait, PaginatorTrait, QueryFilter,
};
use time::OffsetDateTime;
use tracing::warn;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{
    AdminPermission, AdminPermissionSet, RoleId, SshClientKeyId, TargetGroupId, TargetId,
    TargetOptions, UserId, WarpgateError,
};
pub use warpgate_common_http::RequestAuthorization;
pub use warpgate_core::db::is_unique_violation;
use warpgate_core::limited_accounts::known_host_keys_held;
use warpgate_core::logging::{AuditEvent, CredentialChange, CredentialChangedVia};
use warpgate_core::resources::audit::{Audited, Unaudited};
use warpgate_db_entities::{
    AdminRole, Role, Target, TargetGroup, TargetRoleAssignment, TargetSession, User,
    UserAdminRoleAssignment, UserRoleAssignment, begin_write, lock_known_hosts,
};

use super::AdminContext;

pub async fn audited<M: Audited>(admin: &AdminContext, write: Unaudited<M>) -> M {
    write
        .audited(&admin.services().db, admin.changed_by())
        .await
}

pub fn audit_credential(
    admin: &AdminContext,
    change: CredentialChange,
    credential_type: &str,
    credential_name: Option<&str>,
    user: &User::Model,
) {
    AuditEvent::CredentialChanged {
        change,
        credential_type: credential_type.to_owned(),
        credential_name: credential_name.map(str::to_owned),
        via: CredentialChangedVia::Admin,
        user_id: user.id,
        username: user.username.clone(),
        actor_user_id: admin.auth.user_id(),
        actor_username: admin.auth.username().cloned(),
    }
    .emit();
}

/// The admin permissions the request's principal holds — the single place that resolves the
/// permission model from the DB. `has_admin_permission` and the `/info` UI
/// serialization both read the result instead of re-deriving it.
///
/// An admin token holds every permission; a ticket, a bare cluster peer, or an unauthenticated
/// caller holds none (a ticket is scoped to one target and must never confer admin rights).
/// A user's API token holds only the read-only views ([`AdminPermissionSet::token_subset`])
/// unless its user is listed in `http.api_token_service_users`.
pub async fn admin_permission_set(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<AdminPermissionSet, WarpgateError> {
    if matches!(ctx.auth, RequestAuthorization::AdminToken) {
        return Ok(AdminPermissionSet::all());
    }
    let Some(full) = ctx.auth.as_full_user() else {
        return Ok(AdminPermissionSet::none());
    };

    let set = user_admin_permission_set(&ctx.services().db, full.user_id()).await?;
    let config = ctx.services().config.lock().await;
    let set = mask_limited_set(
        set,
        full.username(),
        &config.store.http.access_role_name_prefixes,
    );
    if let RequestAuthorization::UserToken { username, .. } = &ctx.auth {
        return Ok(mask_user_token_set(
            set,
            username,
            &config.store.http.api_token_service_users,
        ));
    }
    Ok(set)
}

/// Limits a user listed in `http.access_role_name_prefixes` to
/// [`AdminPermissionSet::limited_subset`], whatever its admin roles grant.
fn mask_limited_set(
    set: AdminPermissionSet,
    username: &str,
    prefixes: &BTreeMap<String, String>,
) -> AdminPermissionSet {
    if prefix_for(prefixes, username).is_some() {
        set.intersection(AdminPermissionSet::limited_subset())
    } else {
        set
    }
}

/// Limits the admin permissions of a user's API token to the read-only views, unless the
/// token's user is one of `service_users` (matched exactly, with case).
fn mask_user_token_set(
    set: AdminPermissionSet,
    username: &str,
    service_users: &[String],
) -> AdminPermissionSet {
    if service_users.iter().any(|name| name == username) {
        set
    } else {
        set.intersection(AdminPermissionSet::token_subset())
    }
}

/// The username and role-name prefix the request's caller is limited to by
/// `http.access_role_name_prefixes`, if any. Only a full user (a web session
/// or a user's API token) can be limited: the admin token, a ticket and a
/// cluster peer never are. A peer-forwarded request was already checked on the
/// node that received it from the user.
async fn caller_role_prefix(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Option<(String, String)> {
    let full = ctx.auth.as_full_user()?;
    let config = ctx.services().config.lock().await;
    let prefix = prefix_for(
        &config.store.http.access_role_name_prefixes,
        full.username(),
    )?;
    Some((full.username().to_owned(), prefix.to_owned()))
}

/// The prefix `username` is limited to (names are matched ignoring case, as
/// account names are everywhere else).
fn prefix_for<'a>(prefixes: &'a BTreeMap<String, String>, username: &str) -> Option<&'a str> {
    prefixes
        .iter()
        .find(|(name, _)| username_eq_ci(name, username))
        .map(|(_, prefix)| prefix.as_str())
}

/// The first of `role_names` that a user limited to `prefix` may not touch.
fn name_outside_prefix<'a>(prefix: &str, role_names: &[&'a str]) -> Option<&'a str> {
    role_names
        .iter()
        .copied()
        .find(|name| !name.starts_with(prefix))
}

/// The role-name prefix the request's caller is limited to, if any.
pub async fn caller_prefix(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Option<String> {
    caller_role_prefix(ctx).await.map(|(_, prefix)| prefix)
}

/// Refuses a caller limited by `http.access_role_name_prefixes` unless every
/// access role the request touches has a name that starts with its prefix.
/// Call it with the role's current name, and the new one too when the request
/// renames it, after loading the role and before writing anything. A caller
/// who is not limited always passes.
pub async fn require_access_role_names(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    role_names: &[&str],
) -> Result<(), WarpgateError> {
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    match name_outside_prefix(&prefix, role_names) {
        None => Ok(()),
        Some(role_name) => {
            warn!(
                username,
                action,
                role_name,
                prefix,
                "Refusing request: the access role's name does not start with the user's prefix"
            );
            Err(WarpgateError::AccessRoleOutsidePrefix(prefix))
        }
    }
}

/// Refuses a caller limited by `http.access_role_name_prefixes` unless every
/// target group name the request touches starts with its prefix. Call it with
/// the group's current name, and the new one too when the request renames it.
/// A caller who is not limited always passes.
pub async fn require_target_group_names(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    group_names: &[&str],
) -> Result<(), WarpgateError> {
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    match name_outside_prefix(&prefix, group_names) {
        None => Ok(()),
        Some(group_name) => {
            warn!(
                username,
                action,
                group_name,
                prefix,
                "Refusing request: the target group's name does not start with the user's prefix"
            );
            Err(WarpgateError::TargetGroupOutsidePrefix(prefix))
        }
    }
}

/// Refuses a limited caller a `group_id` that is not `None` or a group whose
/// name starts with its prefix (a group that does not exist is refused too).
pub async fn require_target_group_id(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    group_id: Option<TargetGroupId>,
) -> Result<(), WarpgateError> {
    let Some(group_id) = group_id else {
        return Ok(());
    };
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    let group = TargetGroup::Entity::find_by_id(group_id)
        .one(&ctx.services().db)
        .await?;
    if group.as_ref().is_some_and(|g| g.name.starts_with(&prefix)) {
        return Ok(());
    }
    warn!(
        username,
        action,
        %group_id,
        prefix,
        "Refusing request: the target group is missing or its name does not start with the user's prefix"
    );
    Err(WarpgateError::TargetGroupOutsidePrefix(prefix))
}

/// Refuses a caller limited by `http.access_role_name_prefixes` outright, for
/// requests that cannot be held to a role-name prefix (admin roles and who
/// holds them).
pub async fn require_not_role_limited(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
) -> Result<(), WarpgateError> {
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    warn!(
        username,
        action, prefix, "Refusing request: not available to a user limited to a role-name prefix"
    );
    Err(WarpgateError::AccessRolePrefixLimited)
}

/// Whether a target or user with creator `creator` belongs to the user
/// `user_id`. One with no creator belongs to no one, and the nil id is no user.
fn owned_by(user_id: UserId, creator: Option<UserId>) -> bool {
    !user_id.0.is_nil() && creator == Some(user_id)
}

/// The ids of the targets a caller limited by `http.access_role_name_prefixes`
/// created, or `None` when the caller is not limited and sees every target.
pub async fn limited_caller_target_ids(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<Option<HashSet<TargetId>>, WarpgateError> {
    if caller_role_prefix(ctx).await.is_none() {
        return Ok(None);
    }
    let user_id = ctx.auth.user_id();
    if user_id.0.is_nil() {
        return Ok(Some(HashSet::new()));
    }
    let ids = Target::Entity::find()
        .filter(Target::Column::CreatorUserId.eq(user_id))
        .all(&ctx.services().db)
        .await?
        .into_iter()
        .map(|target| target.id)
        .collect();
    Ok(Some(ids))
}

/// Whether the target `target_id` is out of a limited caller's sight: the
/// caller is limited and did not create it (or it does not exist). A caller
/// who is not limited sees everything.
pub async fn target_hidden_from_caller(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    target_id: TargetId,
) -> Result<bool, WarpgateError> {
    Ok(limited_caller_target_ids(ctx)
        .await?
        .is_some_and(|ids| !ids.contains(&target_id)))
}

/// Refuses a caller limited by `http.access_role_name_prefixes` a change to a
/// target it did not create. Call it before writing; a target that does not
/// exist passes, so the route answers 404 as before. A caller who is not limited always passes.
pub async fn require_target_owned(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    target_id: TargetId,
) -> Result<(), WarpgateError> {
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    let Some(target) = Target::Entity::find_by_id(target_id)
        .one(&ctx.services().db)
        .await?
    else {
        return Ok(());
    };
    refuse_unless_owned(ctx, &username, &prefix, action, &target)
}

/// [`require_target_owned`] for a target named rather than identified. A limited
/// caller is refused a name that is empty or matches no target: the approval
/// request carries only the name, so there is nothing to prove ownership of.
pub async fn require_target_name_owned(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    target_name: &str,
) -> Result<(), WarpgateError> {
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    let Some(target) = Target::Entity::find()
        .filter(Target::Column::Name.eq(target_name))
        .one(&ctx.services().db)
        .await?
    else {
        warn!(
            username,
            action, target_name, prefix, "Refusing request: no target of that name"
        );
        return Err(WarpgateError::TargetNotOwned);
    };
    refuse_unless_owned(ctx, &username, &prefix, action, &target)
}

/// Refuses a caller limited by `http.access_role_name_prefixes` an SSH target
/// that connects through a jump host it did not create: through it the caller
/// would reach whatever that host reaches. One that does not exist is refused
/// too, and so is one that somebody else has set on the caller's own target.
pub async fn require_jump_host_owned(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    options: &TargetOptions,
) -> Result<(), WarpgateError> {
    let TargetOptions::Ssh(options) = options else {
        return Ok(());
    };
    let Some(jump_host) = options.jump_host else {
        return Ok(());
    };
    if !target_hidden_from_caller(ctx, jump_host).await? {
        return Ok(());
    }
    warn!(
        username = ctx.auth.username().map(String::as_str).unwrap_or_default(),
        action,
        %jump_host,
        "Refusing request: the jump host was not created by this user"
    );
    Err(WarpgateError::TargetNotOwned)
}

fn refuse_unless_owned(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    username: &str,
    prefix: &str,
    action: &str,
    target: &Target::Model,
) -> Result<(), WarpgateError> {
    if owned_by(ctx.auth.user_id(), target.creator_user_id) {
        return Ok(());
    }
    warn!(
        username,
        action,
        target_id = %target.id,
        prefix,
        "Refusing request: the target was not created by this user"
    );
    Err(WarpgateError::TargetNotOwned)
}

/// The host and port pairs of the SSH targets a caller limited by
/// `http.access_role_name_prefixes` created, or `None` when the caller is not
/// limited. A port left out of the target's options is the default, 22.
pub async fn limited_caller_ssh_endpoints(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<Option<HashSet<(String, i32)>>, WarpgateError> {
    if caller_role_prefix(ctx).await.is_none() {
        return Ok(None);
    }
    let endpoints = ssh_endpoints_of(&ctx.services().db, ctx.auth.user_id()).await?;
    Ok(Some(endpoints))
}

/// The host and port pairs of the SSH targets that the user `user_id` created.
async fn ssh_endpoints_of<C: ConnectionTrait>(
    db: &C,
    user_id: UserId,
) -> Result<HashSet<(String, i32)>, WarpgateError> {
    if user_id.0.is_nil() {
        return Ok(HashSet::new());
    }
    let endpoints = Target::Entity::find()
        .filter(Target::Column::CreatorUserId.eq(user_id))
        .filter(Target::Column::Kind.eq(Target::TargetKind::Ssh))
        .all(db)
        .await?
        .into_iter()
        .filter_map(|target| {
            let host = target.options.pointer("/ssh/host")?.as_str()?.to_owned();
            let port = target
                .options
                .pointer("/ssh/port")
                .map_or(Some(22), serde_json::Value::as_i64)?;
            Some((host, i32::try_from(port).ok()?))
        })
        .collect();
    Ok(endpoints)
}

/// The stored SSH keys that the targets a caller limited by
/// `http.access_role_name_prefixes` created are set to use, or `None` when the
/// caller is not limited.
pub async fn limited_caller_ssh_key_ids(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<Option<HashSet<SshClientKeyId>>, WarpgateError> {
    let Some(ids) = limited_caller_target_ids(ctx).await? else {
        return Ok(None);
    };
    let keys = Target::Entity::find()
        .filter(Target::Column::Id.is_in(ids))
        .filter(Target::Column::Kind.eq(Target::TargetKind::Ssh))
        .all(&ctx.services().db)
        .await?
        .into_iter()
        .filter_map(|target| {
            serde_json::from_value(target.options.pointer("/ssh/auth/key_id")?.clone()).ok()
        })
        .collect();
    Ok(Some(keys))
}

/// Begins the transaction in which a caller without the configuration
/// permission changes the known host keys of `host` and `port`. No target
/// leaves an address between the check and the commit. The caller is refused
/// with `refusal` unless it is limited by
/// `http.access_role_name_prefixes` and created an SSH target there. It is
/// refused too when the keys also matter to a target that is not its own or
/// that has a stored credential ([`known_host_keys_held`]).
pub async fn begin_own_known_host_write(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    refusal: WarpgateError,
    host: &str,
    port: i32,
) -> Result<DatabaseTransaction, WarpgateError> {
    if caller_role_prefix(ctx).await.is_none() {
        return Err(refusal);
    }
    let user_id = ctx.auth.user_id();
    let txn = begin_write(&ctx.services().db).await?;
    lock_known_hosts(&txn).await?;
    let own = ssh_endpoints_of(&txn, user_id).await?;
    if !own.contains(&(host.to_owned(), port)) {
        return Err(refusal);
    }
    if !known_host_keys_held(&txn, user_id, host, port).await? {
        return Ok(txn);
    }
    warn!(
        username = ctx.auth.username().map_or_default(String::as_str),
        host,
        port,
        "Refusing request: another user's target, or one with a stored credential, relies on the host keys of this address"
    );
    Err(WarpgateError::LimitedKnownHost)
}

/// The sessions a caller limited by `http.access_role_name_prefixes` may see
/// and close.
#[derive(Clone, Debug)]
pub struct LimitedSessionScope {
    /// The caller's account (the nil id is no account, and owns nothing).
    pub user_id: UserId,
    /// The targets the caller created.
    pub own_target_ids: HashSet<TargetId>,
    /// The access roles whose name starts with the caller's prefix. A user
    /// holding one of them (not revoked) is bound to the caller.
    pub prefix_role_ids: Vec<RoleId>,
}

impl LimitedSessionScope {
    /// Whether the user `user_id` holds an access role inside the caller's
    /// prefix (revoked assignments do not count; expired ones do, as in
    /// [`require_may_change_user`]).
    pub async fn binds_user(
        &self,
        db: &sea_orm::DatabaseConnection,
        user_id: Option<UserId>,
    ) -> Result<bool, WarpgateError> {
        let Some(user_id) = user_id else {
            return Ok(false);
        };
        if self.user_id.0.is_nil() || self.prefix_role_ids.is_empty() {
            return Ok(false);
        }
        Ok(UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(user_id))
            .filter(UserRoleAssignment::Column::RoleId.is_in(self.prefix_role_ids.clone()))
            .filter(UserRoleAssignment::Column::RevokedAt.is_null())
            .count(db)
            .await?
            > 0)
    }
}

/// The session scope of a caller limited by `http.access_role_name_prefixes`,
/// or `None` when the caller is not limited and sees every session.
pub async fn limited_session_scope(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<Option<LimitedSessionScope>, WarpgateError> {
    let Some((_, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(None);
    };
    let Some(own_target_ids) = limited_caller_target_ids(ctx).await? else {
        return Ok(None);
    };
    let user_id = ctx.auth.user_id();
    let prefix_role_ids = if user_id.0.is_nil() {
        vec![]
    } else {
        Role::Entity::find()
            .all(&ctx.services().db)
            .await?
            .into_iter()
            .filter(|role| name_outside_prefix(&prefix, &[role.name.as_str()]).is_none())
            .map(|role| role.id)
            .collect()
    };
    Ok(Some(LimitedSessionScope {
        user_id,
        own_target_ids,
        prefix_role_ids,
    }))
}

/// Where a user session stands for a caller limited by
/// `http.access_role_name_prefixes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitedSessionStanding {
    /// Listed, and the caller may close it: every target session is on a
    /// target the caller created, or there is none and the session's user is
    /// bound to the caller's prefix.
    Closable,
    /// Listed (without the other targets), but on targets of another instance
    /// too, so the caller may not close it.
    Shared,
    /// Not listed, and not closable.
    Hidden,
}

impl LimitedSessionScope {
    /// Where `session`, with target sessions on `target_ids`, stands for this
    /// caller. The nil id is no account: everything is hidden from it.
    pub async fn standing(
        &self,
        db: &sea_orm::DatabaseConnection,
        session: &warpgate_db_entities::UserSession::Model,
        target_ids: &[TargetId],
    ) -> Result<LimitedSessionStanding, WarpgateError> {
        if self.user_id.0.is_nil() {
            return Ok(LimitedSessionStanding::Hidden);
        }
        if target_ids.is_empty() {
            return Ok(if self.binds_user(db, session.user_id).await? {
                LimitedSessionStanding::Closable
            } else {
                LimitedSessionStanding::Hidden
            });
        }
        let own = target_ids
            .iter()
            .filter(|id| self.own_target_ids.contains(id))
            .count();
        Ok(if own == target_ids.len() {
            LimitedSessionStanding::Closable
        } else if own > 0 {
            LimitedSessionStanding::Shared
        } else {
            LimitedSessionStanding::Hidden
        })
    }
}

/// How much of a user session a close by this caller ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionClose {
    /// The whole user session, as for a caller who is not limited.
    Whole,
}

/// Decides what a close of `session` by a caller ends. A caller who is not
/// limited ends the whole session; so does a limited caller for a session
/// that is [`LimitedSessionStanding::Closable`]. A shared session is refused
/// with [`WarpgateError::SessionSharedWithOtherInstance`], a hidden one with
/// [`WarpgateError::TargetNotOwned`]. Call it before closing.
pub async fn session_close_for_caller(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    session: &warpgate_db_entities::UserSession::Model,
) -> Result<SessionClose, WarpgateError> {
    let Some(scope) = limited_session_scope(ctx).await? else {
        return Ok(SessionClose::Whole);
    };
    let db = &ctx.services().db;
    let session_id = session.id;
    let target_ids: Vec<TargetId> = TargetSession::Entity::find()
        .filter(TargetSession::Column::UserSessionId.eq(session_id))
        .all(db)
        .await?
        .into_iter()
        .map(|session| session.target_id)
        .collect();
    match scope.standing(db, session, &target_ids).await? {
        LimitedSessionStanding::Closable => Ok(SessionClose::Whole),
        LimitedSessionStanding::Shared => {
            warn!(
                action,
                %session_id,
                "Refusing request: the session is also on targets of another instance"
            );
            Err(WarpgateError::SessionSharedWithOtherInstance)
        }
        LimitedSessionStanding::Hidden => {
            warn!(
                action,
                %session_id,
                "Refusing request: the session is not on targets this user created, nor a target-less session of a user bound to its prefix"
            );
            Err(WarpgateError::TargetNotOwned)
        }
    }
}

/// The names of the targets a limited caller created (`None` when not limited).
pub async fn limited_caller_target_names(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<Option<HashSet<String>>, WarpgateError> {
    let Some(ids) = limited_caller_target_ids(ctx).await? else {
        return Ok(None);
    };
    let names = Target::Entity::find()
        .filter(Target::Column::Id.is_in(ids))
        .all(&ctx.services().db)
        .await?
        .into_iter()
        .map(|target| target.name)
        .collect();
    Ok(Some(names))
}

/// Logs a warning when `role_name` is granted to `grantee`, a user created by
/// an account listed in `http.access_role_name_prefixes`, and the name is
/// outside that account's prefix. It never refuses: an unlimited admin may
/// grant any role, but the credentials the listed account set on the user stay
/// with the user, so the grant is worth a line in the log. Returns whether it
/// warned. Call it for any caller, once the grant is made.
pub async fn warn_role_outside_creator_prefix(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    grantee: &User::Model,
    role_name: &str,
) -> Result<bool, WarpgateError> {
    let Some(creator_id) = grantee.creator_user_id else {
        return Ok(false);
    };
    let Some(creator) = User::Entity::find_by_id(creator_id)
        .one(&ctx.services().db)
        .await?
    else {
        return Ok(false);
    };
    let prefix = {
        let config = ctx.services().config.lock().await;
        prefix_for(
            &config.store.http.access_role_name_prefixes,
            &creator.username,
        )
        .map(str::to_owned)
    };
    let Some(prefix) = prefix else {
        return Ok(false);
    };
    if name_outside_prefix(&prefix, &[role_name]).is_none() {
        return Ok(false);
    }
    warn!(
        username = %grantee.username,
        role_name,
        creator = %creator.username,
        prefix,
        "An access role outside the creating account's prefix was granted to a user that account created; credentials it set on the user stay with the user"
    );
    Ok(true)
}

/// Refuses a limited caller renaming a user that is itself limited: the name
/// is what the limit is keyed on, so a rename would lift it.
pub async fn require_may_rename_user(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    current_username: &str,
) -> Result<(), WarpgateError> {
    if caller_role_prefix(ctx).await.is_none() {
        return Ok(());
    }
    let limited = {
        let config = ctx.services().config.lock().await;
        prefix_for(
            &config.store.http.access_role_name_prefixes,
            current_username,
        )
        .is_some()
    };
    if limited {
        require_not_role_limited(ctx, "rename a limited user").await
    } else {
        Ok(())
    }
}

/// Which rule a request to change another user's account is held to when the
/// caller is limited by `http.access_role_name_prefixes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserChange {
    /// A credential addition or a record edit: only a user the caller created,
    /// and that user must also pass the role rule.
    OwnedOnly,
    /// Deleting a public key: a user the caller created that holds no admin
    /// role and no live role outside the prefix (it may hold none), or any user
    /// that passes the role rule.
    OwnedOrInPrefix,
    /// Deleting a user: only a user the caller created, holding no admin role
    /// and no live access role outside the prefix (it may hold none).
    OwnedDelete,
    /// Adding or changing an access role: any user that holds no admin role. Its
    /// other access roles, live, revoked or none, do not matter: the route
    /// checks that the role itself is inside the prefix.
    RoleAdd,
    /// Revoking an access role: a user that holds no admin role, and holds a
    /// live access role or was created by the caller.
    RoleRemove,
}

impl UserChange {
    /// Whether the change touches one access role only. The route holds that
    /// role to the caller's prefix, so the user's other roles do not count.
    const fn is_role_change(self) -> bool {
        matches!(self, Self::RoleAdd | Self::RoleRemove)
    }
}

/// Refuses a caller limited by `http.access_role_name_prefixes` a change to
/// another user's account (record, credentials, roles, deletion), by the rule
/// of `change`. The role rule: the user holds no admin role, holds at least one
/// live access role, and every live access role it holds has a name that
/// starts with the caller's prefix. Otherwise the caller could set a
/// credential on a user with wider access and sign in as that user. For a
/// change of one access role ([`UserChange::RoleAdd`], [`UserChange::RoleRemove`])
/// roles outside the prefix do not count against the user: such a call reaches
/// only a role inside the prefix, so two limited callers can share a user and
/// each can take its own role back. A user with no live role fails the role
/// rule, except for [`UserChange::RoleAdd`]: a limited caller may give a role
/// back to a user whose only role it took away. A user the caller created
/// passes every rule but [`UserChange::OwnedOnly`]'s role rule. A caller's
/// own account is not covered here. An access
/// role counts as held until it is revoked, expired or not. Used by the
/// user-mutation guards, so it covers every route behind them.
pub async fn require_may_change_user(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    user_id: UserId,
    change: UserChange,
) -> Result<(), WarpgateError> {
    let Some((username, prefix)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    if ctx.auth.user_id() == user_id {
        return Ok(());
    }
    let db = &ctx.services().db;
    // A user that does not exist is not owned, and is held to the role rule.
    let user = User::Entity::find_by_id(user_id).one(db).await?;
    let owned = user
        .as_ref()
        .is_some_and(|user| owned_by(ctx.auth.user_id(), user.creator_user_id));
    if user.is_some() && !owned && matches!(change, UserChange::OwnedOnly | UserChange::OwnedDelete)
    {
        warn!(
            username,
            action,
            %user_id,
            prefix,
            "Refusing request: the user was not created by this caller"
        );
        return Err(WarpgateError::UserNotOwned);
    }
    let admin_roles = UserAdminRoleAssignment::Entity::find()
        .filter(UserAdminRoleAssignment::Column::UserId.eq(user_id))
        .count(db)
        .await?;
    let role_ids: Vec<RoleId> = UserRoleAssignment::Entity::find()
        .filter(UserRoleAssignment::Column::UserId.eq(user_id))
        .filter(UserRoleAssignment::Column::RevokedAt.is_null())
        .all(db)
        .await?
        .into_iter()
        .map(|assignment| assignment.role_id)
        .collect();
    let roles = Role::Entity::find()
        .filter(Role::Column::Id.is_in(role_ids))
        .all(db)
        .await?;
    let names: Vec<&str> = roles.iter().map(|role| role.name.as_str()).collect();
    let outside = name_outside_prefix(&prefix, &names);
    // Adding a role needs no more than that the user holds no admin role: what
    // it may be given is a role inside the prefix, whether it never held one,
    // lost them all or holds others.
    let role_add = change == UserChange::RoleAdd;
    // A user the caller created passes every call but a credential addition or
    // record edit with no roles, so long as it holds no admin role and no live
    // role outside the prefix: once it is granted one, the caller can change
    // only its roles inside the prefix.
    let owned_any_roles = owned && change != UserChange::OwnedOnly;
    let outside = if change.is_role_change() {
        None
    } else {
        outside
    };
    if admin_roles == 0 && outside.is_none() && (role_add || owned_any_roles || !names.is_empty()) {
        return Ok(());
    }
    warn!(
        username,
        action,
        %user_id,
        role_name = outside.unwrap_or_default(),
        prefix,
        "Refusing request: the user holds an admin role, no access role, or an access role outside the caller's prefix"
    );
    Err(match outside {
        Some(_) => WarpgateError::AccessRoleOutsidePrefix(prefix),
        None => WarpgateError::AccessRolePrefixLimited,
    })
}

/// Refuses a caller limited by `http.access_role_name_prefixes` a look at a
/// user's credentials unless it may change them: the rule of
/// [`UserChange::OwnedOnly`]. A caller who is not limited always passes, and so
/// does one that asks about its own account.
pub async fn require_may_read_credentials(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    user_id: UserId,
) -> Result<(), WarpgateError> {
    require_may_change_user(ctx, "read credentials", user_id, UserChange::OwnedOnly).await
}

/// Refuses a caller limited by `http.access_role_name_prefixes` a look at the
/// public keys of a user that has nothing to do with it. It may read those of
/// its own account, of a user it created, and of one that holds, not revoked
/// or expired, an access role inside its prefix or one that opens a target it created,
/// whatever else that user holds. A caller who is not limited always passes.
pub async fn require_may_read_public_keys(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    user_id: UserId,
) -> Result<(), WarpgateError> {
    let Some(sight) = limited_sight(ctx).await? else {
        return Ok(());
    };
    let db = &ctx.services().db;
    if let Some(user) = User::Entity::find_by_id(user_id).one(db).await?
        && sight.sees_user(db, &user).await?
    {
        return Ok(());
    }
    warn!(
        %user_id,
        "Refusing request: the user was not created by this caller and holds no access role of its own"
    );
    Err(WarpgateError::AccessRolePrefixLimited)
}

/// Refuses a caller limited by `http.access_role_name_prefixes` to give or
/// change an access role with an expiry that has passed: it would open nothing.
/// A caller who is not limited always passes.
pub async fn require_expiry_ahead(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    action: &str,
    expires_at: Option<OffsetDateTime>,
) -> Result<(), WarpgateError> {
    let Some((username, _)) = caller_role_prefix(ctx).await else {
        return Ok(());
    };
    if expires_at.is_none_or(|expires_at| expires_at > OffsetDateTime::now_utc()) {
        return Ok(());
    }
    warn!(
        username,
        action, "Refusing request: the expiry of the access role has passed"
    );
    Err(WarpgateError::LimitedRoleExpiry)
}

/// The access roles and users a caller limited by
/// `http.access_role_name_prefixes` finds in lists.
pub struct LimitedSight {
    user_id: UserId,
    role_ids: HashSet<RoleId>,
}

impl LimitedSight {
    /// A role whose name starts with the caller's prefix, or one that opens a
    /// target the caller created.
    pub fn sees_role(&self, role_id: RoleId) -> bool {
        self.role_ids.contains(&role_id)
    }

    /// The users among `users` that are the caller itself, were created by it,
    /// or hold a role it sees. An assignment counts until it is revoked or
    /// expires.
    pub async fn users_seen(
        &self,
        db: &sea_orm::DatabaseConnection,
        users: Vec<User::Model>,
    ) -> Result<Vec<User::Model>, WarpgateError> {
        let held = UserRoleAssignment::Column::RoleId.is_in(self.role_ids.iter().copied());
        let mut holders = UserRoleAssignment::Entity::find_active().filter(held);
        if let [user] = users.as_slice() {
            holders = holders.filter(UserRoleAssignment::Column::UserId.eq(user.id));
        }
        let holders: HashSet<UserId> = holders
            .all(db)
            .await?
            .into_iter()
            .map(|assignment| assignment.user_id)
            .collect();
        Ok(users
            .into_iter()
            .filter(|user| {
                owned_by(self.user_id, Some(user.id))
                    || owned_by(self.user_id, user.creator_user_id)
                    || holders.contains(&user.id)
            })
            .collect())
    }

    pub async fn sees_user(
        &self,
        db: &sea_orm::DatabaseConnection,
        user: &User::Model,
    ) -> Result<bool, WarpgateError> {
        Ok(!self.users_seen(db, vec![user.clone()]).await?.is_empty())
    }
}

/// What the request's caller sees of roles and users, or `None` when it is not
/// limited by `http.access_role_name_prefixes` and sees everything.
pub async fn limited_sight(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<Option<LimitedSight>, WarpgateError> {
    let Some(scope) = limited_session_scope(ctx).await? else {
        return Ok(None);
    };
    let on_own_targets = TargetRoleAssignment::Entity::find()
        .filter(TargetRoleAssignment::Column::TargetId.is_in(scope.own_target_ids))
        .all(&ctx.services().db)
        .await?;
    Ok(Some(LimitedSight {
        user_id: scope.user_id,
        role_ids: scope
            .prefix_role_ids
            .into_iter()
            .chain(
                on_own_targets
                    .into_iter()
                    .map(|assignment| assignment.role_id),
            )
            .collect(),
    }))
}

pub async fn user_admin_permission_set(
    db: &sea_orm::DatabaseConnection,
    user_id: warpgate_common::UserId,
) -> Result<AdminPermissionSet, WarpgateError> {
    let Some(user_model) = User::Entity::find_by_id(user_id).one(db).await? else {
        return Ok(AdminPermissionSet::none());
    };

    let roles = user_model.find_related(AdminRole::Entity).all(db).await?;
    Ok(AdminPermissionSet::from_roles(
        roles.into_iter().map(Into::into),
    ))
}

pub async fn has_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    specific_permission: Option<AdminPermission>,
) -> Result<bool, WarpgateError> {
    let permissions = admin_permission_set(ctx).await?;
    Ok(match specific_permission {
        Some(permission) => permissions.contains(permission),
        None => permissions.is_admin(),
    })
}

pub async fn require_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    specific_permission: Option<AdminPermission>,
) -> Result<(), WarpgateError> {
    if has_admin_permission(ctx, specific_permission).await? {
        Ok(())
    } else {
        Err(match specific_permission {
            Some(p) => WarpgateError::NoAdminPermission(p),
            None => WarpgateError::NoAdminAccess,
        })
    }
}

/// Gate for endpoints that might have to be forwarded between nodes - so they
/// accept an authenticated cluster peer (the origin node has already authorized
/// the admin before forwarding)
pub async fn require_cluster_or_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    permission: AdminPermission,
) -> Result<(), WarpgateError> {
    if ctx.auth.is_cluster_peer() {
        return Ok(());
    }
    require_admin_permission(ctx, Some(permission)).await
}

pub fn case_insensitive_search<C, I>(search: &str, columns: I) -> impl IntoCondition
where
    C: ColumnTrait,
    I: IntoIterator<Item = C>,
{
    case_insensitive_search_expr(search, columns.into_iter().map(Expr::col))
}

/// [`case_insensitive_search`] over arbitrary expressions, for columns that need
/// to be coerced into text first - see [`json_as_text`].
pub fn case_insensitive_search_expr<I>(search: &str, expressions: I) -> impl IntoCondition
where
    I: IntoIterator<Item = SimpleExpr>,
{
    let search_pattern = format!("%{}%", search.to_lowercase());

    expressions
        .into_iter()
        .fold(Condition::any(), |condition, expression| {
            condition.add(Expr::expr(Func::lower(expression)).like(search_pattern.clone()))
        })
}

/// Casts a JSON column to text so that string functions such as `lower()` can be
/// applied to it.
///
/// Postgres has no `lower(json)` overload and won't coerce implicitly, unlike
/// SQLite and MySQL. MySQL in turn spells the cast target `char`, not `text`.
pub fn json_as_text<C: ColumnTrait>(backend: DbBackend, column: C) -> SimpleExpr {
    Expr::col(column).cast_as(match backend {
        DbBackend::MySql => Alias::new("char"),
        _ => Alias::new("text"),
    })
}

#[cfg(test)]
mod token_mask_tests {
    use std::collections::BTreeMap;

    use warpgate_common::{AdminPermission, AdminPermissionSet};

    use super::{mask_limited_set, mask_user_token_set};

    fn prefixes() -> BTreeMap<String, String> {
        BTreeMap::from([("svc-limited".to_owned(), "lim-".to_owned())])
    }

    #[test]
    fn limited_user_holds_only_the_limited_subset() {
        let masked = mask_limited_set(AdminPermissionSet::all(), "Svc-Limited", &prefixes());
        assert_eq!(masked, AdminPermissionSet::limited_subset());
        for perm in [
            AdminPermission::ConfigEdit,
            AdminPermission::AdminRolesManage,
            AdminPermission::ApproveSessions,
            AdminPermission::TicketRequestsManage,
            AdminPermission::RecordingsView,
        ] {
            assert!(!masked.contains(perm), "{perm:?} must not be held");
        }
        for perm in [
            AdminPermission::TargetsCreate,
            AdminPermission::TargetsEdit,
            AdminPermission::TargetsDelete,
            AdminPermission::UsersCreate,
            AdminPermission::UsersEdit,
            AdminPermission::UsersDelete,
            AdminPermission::AccessRolesCreate,
            AdminPermission::AccessRolesEdit,
            AdminPermission::AccessRolesDelete,
            AdminPermission::AccessRolesAssign,
            AdminPermission::TicketsCreate,
            AdminPermission::TicketsDelete,
            AdminPermission::SessionsView,
            AdminPermission::SessionsTerminate,
        ] {
            assert!(masked.contains(perm), "{perm:?} must stay held");
        }
    }

    #[test]
    fn limited_mask_never_adds_a_permission() {
        let none = mask_limited_set(AdminPermissionSet::none(), "svc-limited", &prefixes());
        assert_eq!(none, AdminPermissionSet::none());
        let one = AdminPermissionSet::all().intersection(AdminPermissionSet::token_subset());
        // Only the session view is in both the token and the limited subsets.
        let masked = mask_limited_set(one, "svc-limited", &prefixes());
        assert!(masked.contains(AdminPermission::SessionsView));
        assert!(!masked.contains(AdminPermission::RecordingsView));
    }

    #[test]
    fn unlisted_user_keeps_its_set() {
        let set = mask_limited_set(AdminPermissionSet::all(), "alice", &prefixes());
        assert_eq!(set, AdminPermissionSet::all());
        let set = mask_limited_set(AdminPermissionSet::all(), "alice", &BTreeMap::new());
        assert_eq!(set, AdminPermissionSet::all());
    }

    #[test]
    fn user_token_admin_set_is_masked() {
        let masked = mask_user_token_set(AdminPermissionSet::all(), "alice", &[]);
        assert_eq!(masked, AdminPermissionSet::token_subset());
        assert!(masked.contains(AdminPermission::SessionsView));
        assert!(!masked.contains(AdminPermission::UsersEdit));
        assert!(!masked.contains(AdminPermission::ConfigEdit));

        // a listed name that differs by case does not match
        let listed = vec!["Alice".to_owned()];
        assert_eq!(
            mask_user_token_set(AdminPermissionSet::all(), "alice", &listed),
            AdminPermissionSet::token_subset()
        );

        // a user with no admin role stays a non-admin
        assert!(!mask_user_token_set(AdminPermissionSet::none(), "alice", &[]).is_admin());
    }

    #[test]
    fn service_user_token_keeps_admin_set() {
        let listed = vec!["other".to_owned(), "svc".to_owned()];
        assert_eq!(
            mask_user_token_set(AdminPermissionSet::all(), "svc", &listed),
            AdminPermissionSet::all()
        );
        // other users in the same config stay masked
        assert_eq!(
            mask_user_token_set(AdminPermissionSet::all(), "alice", &listed),
            AdminPermissionSet::token_subset()
        );
    }
}

#[cfg(test)]
mod role_prefix_tests {
    use std::collections::BTreeMap;

    use warpgate_common::{TargetId, UserId, WarpgateError};
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};

    use super::{
        name_outside_prefix, prefix_for, require_access_role_names, require_may_rename_user,
        require_not_role_limited,
    };
    use crate::api::test_support::{context, services, setup_db, user_token};

    #[test]
    fn prefix_is_looked_up_by_username_ignoring_case() {
        let map = BTreeMap::from([("Svc".to_owned(), "a-".to_owned())]);
        assert_eq!(prefix_for(&map, "Svc"), Some("a-"));
        assert_eq!(prefix_for(&map, "svc"), Some("a-"));
        assert_eq!(prefix_for(&map, "SVC"), Some("a-"));
        assert_eq!(prefix_for(&map, "other"), None);
        assert_eq!(prefix_for(&map, "Svc "), None);
        assert_eq!(prefix_for(&BTreeMap::new(), "Svc"), None);
    }

    #[test]
    fn names_are_checked_with_a_case_sensitive_starts_with() {
        assert_eq!(name_outside_prefix("a-", &[]), None);
        assert_eq!(name_outside_prefix("a-", &["a-x", "a-"]), None);
        assert_eq!(name_outside_prefix("a-", &["a-x", "b-x"]), Some("b-x"));
        assert_eq!(name_outside_prefix("a-", &["A-x"]), Some("A-x"));
        assert_eq!(name_outside_prefix("a-", &["xa-"]), Some("xa-"));
        assert_eq!(name_outside_prefix("a-", &["a"]), Some("a"));
        assert_eq!(name_outside_prefix("a-", &[""]), Some(""));
        // every name is checked, not just the first
        assert_eq!(
            name_outside_prefix("a-", &["a-old", "b-new"]),
            Some("b-new")
        );
    }

    #[tokio::test]
    async fn only_a_listed_full_user_is_limited() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "a-")]).await;
        let session = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: UserId(uuid::Uuid::new_v4()),
            username: "svc".into(),
        });
        let ticket = RequestAuthorization::Session(SessionAuthorization::Ticket {
            user_id: UserId(uuid::Uuid::new_v4()),
            username: "svc".into(),
            target_id: TargetId(uuid::Uuid::new_v4()),
            ticket_id: None,
        });

        for (auth, limited) in [
            (user_token("svc"), true),
            (session, true),
            (user_token("SVC"), true),
            (user_token("other"), false),
            (RequestAuthorization::AdminToken, false),
            (RequestAuthorization::ClusterPeer, false),
            (ticket, false),
        ] {
            let ctx = context(&services, auth).await;
            let result = require_access_role_names(&ctx, "test", &["b-role"]).await;
            assert_eq!(
                matches!(result, Err(WarpgateError::AccessRoleOutsidePrefix(ref p)) if p == "a-"),
                limited
            );
            assert_eq!(
                require_access_role_names(&ctx, "test", &["a-role"])
                    .await
                    .is_ok(),
                true
            );
            assert_eq!(
                require_not_role_limited(&ctx, "test").await.is_err(),
                limited
            );
            assert_eq!(require_may_rename_user(&ctx, "svc").await.is_err(), limited);
            assert!(require_may_rename_user(&ctx, "alice").await.is_ok());
        }
    }

    #[tokio::test]
    async fn with_no_prefixes_configured_nobody_is_limited() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let ctx = context(&services, user_token("svc")).await;
        assert!(
            require_access_role_names(&ctx, "test", &["anything"])
                .await
                .is_ok()
        );
        assert!(require_not_role_limited(&ctx, "test").await.is_ok());
    }
}

#[cfg(test)]
mod change_user_tests {
    use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
    use warpgate_common::{UserId, WarpgateError};
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_db_entities::{Role, UserAdminRoleAssignment, UserRoleAssignment};

    use super::{UserChange, require_may_change_user, warn_role_outside_creator_prefix};
    use crate::api::test_support::{
        context, insert_role, insert_user, insert_user_by, services, setup_db, user_token,
        user_token_for,
    };

    async fn grant(db: &sea_orm::DatabaseConnection, user: UserId, role: &Role::Model) {
        UserRoleAssignment::Entity::idempotent_grant(db, user, role.id, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn role_add_to_an_own_user_keeps_the_prefix_rule() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(uuid::Uuid::new_v4());
        let limited = context(&services, user_token_for("svc", svc_id)).await;
        let inside = insert_role(&db, "team-a/x").await;
        let outside = insert_role(&db, "prod-x").await;

        let fresh = insert_user_by(&db, "fresh", Some(svc_id)).await;
        let in_only = insert_user_by(&db, "in-only", Some(svc_id)).await;
        grant(&db, in_only.id, &inside).await;
        let mixed = insert_user_by(&db, "mixed", Some(svc_id)).await;
        grant(&db, mixed.id, &inside).await;
        grant(&db, mixed.id, &outside).await;
        let admin = insert_user_by(&db, "admin", Some(svc_id)).await;
        make_admin(&db, admin.id).await;

        for user in [&fresh, &in_only] {
            for change in [
                UserChange::RoleAdd,
                UserChange::OwnedOrInPrefix,
                UserChange::OwnedDelete,
            ] {
                assert!(
                    require_may_change_user(&limited, "t", user.id, change)
                        .await
                        .is_ok()
                );
            }
        }
        // A user it did not create, even one with no roles, is never deleted.
        let foreign = insert_user(&db, "foreign").await;
        let foreign_in = insert_user(&db, "foreign-in").await;
        grant(&db, foreign_in.id, &inside).await;
        for user in [&foreign, &foreign_in] {
            assert!(matches!(
                require_may_change_user(&limited, "t", user.id, UserChange::OwnedDelete).await,
                Err(warpgate_common::WarpgateError::UserNotOwned)
            ));
        }
        for (user, roles_allowed) in [(&mixed, true), (&admin, false)] {
            for change in [UserChange::RoleAdd, UserChange::RoleRemove] {
                assert_eq!(
                    require_may_change_user(&limited, "t", user.id, change)
                        .await
                        .is_ok(),
                    roles_allowed,
                    "{} {change:?}",
                    user.username
                );
            }
            // Once it holds an admin role or a role outside the prefix, the
            // caller can no longer remove its keys or delete it either.
            for change in [UserChange::OwnedOrInPrefix, UserChange::OwnedDelete] {
                assert!(
                    require_may_change_user(&limited, "t", user.id, change)
                        .await
                        .is_err()
                );
            }
        }
    }

    async fn make_admin(db: &sea_orm::DatabaseConnection, user: UserId) {
        let admin_role = warpgate_db_entities::AdminRole::Entity::find()
            .one(db)
            .await
            .unwrap()
            .expect("a built-in admin role exists");
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(user),
            admin_role_id: Set(admin_role.id),
        }
        .insert(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_limited_caller_changes_only_users_with_roles_all_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(uuid::Uuid::new_v4());
        let none = insert_user_by(&db, "no-roles", Some(svc_id)).await;
        let inside = insert_user_by(&db, "inside", Some(svc_id)).await;
        let mixed = insert_user_by(&db, "mixed", Some(svc_id)).await;
        let outside = insert_user_by(&db, "outside", Some(svc_id)).await;
        let admin = insert_user_by(&db, "admin", Some(svc_id)).await;
        let revoked = insert_user_by(&db, "revoked", Some(svc_id)).await;
        let a = insert_role(&db, "team-a/ops").await;
        let b = insert_role(&db, "team-b/ops").await;
        grant(&db, inside.id, &a).await;
        grant(&db, mixed.id, &a).await;
        grant(&db, mixed.id, &b).await;
        grant(&db, outside.id, &b).await;
        make_admin(&db, admin.id).await;
        grant(&db, revoked.id, &b).await;
        UserRoleAssignment::Entity::update_many()
            .col_expr(
                UserRoleAssignment::Column::RevokedAt,
                sea_orm::sea_query::Expr::value(time::OffsetDateTime::now_utc()),
            )
            .filter(UserRoleAssignment::Column::UserId.eq(revoked.id))
            .exec(&db)
            .await
            .unwrap();

        let limited = context(&services, user_token_for("svc", svc_id)).await;
        for (user, allowed) in [
            (&none, false),
            (&inside, true),
            (&revoked, false),
            (&mixed, false),
            (&outside, false),
            (&admin, false),
        ] {
            let result =
                require_may_change_user(&limited, "test", user.id, UserChange::OwnedOnly).await;
            assert_eq!(result.is_ok(), allowed, "{}", user.username);
            if !allowed {
                assert!(matches!(
                    result,
                    Err(WarpgateError::AccessRoleOutsidePrefix(_)
                        | WarpgateError::AccessRolePrefixLimited)
                ));
            }
        }

        // Adding a role to a user the caller created needs only that it holds
        // no admin role: a user whose roles were all revoked may get a role
        // again, and so may one with roles outside the prefix.
        for (user, allowed) in [
            (&none, true),
            (&revoked, true),
            (&inside, true),
            (&mixed, true),
            (&outside, true),
            (&admin, false),
        ] {
            let result =
                require_may_change_user(&limited, "test", user.id, UserChange::RoleAdd).await;
            assert_eq!(result.is_ok(), allowed, "{} (role add)", user.username);
        }

        // Callers that are not limited change anyone.
        for auth in [
            RequestAuthorization::AdminToken,
            user_token("someone-else"),
            RequestAuthorization::ClusterPeer,
        ] {
            let ctx = context(&services, auth).await;
            for user in [&mixed, &outside, &admin] {
                assert!(
                    require_may_change_user(&ctx, "test", user.id, UserChange::OwnedOnly)
                        .await
                        .is_ok()
                );
            }
        }
    }

    #[tokio::test]
    async fn a_grant_outside_the_creating_accounts_prefix_is_noticed() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc = insert_user(&db, "svc").await;
        let other = insert_user(&db, "other").await;
        let made = insert_user_by(&db, "made", Some(svc.id)).await;
        let made_by_other = insert_user_by(&db, "made-by-other", Some(other.id)).await;
        let unowned = insert_user(&db, "unowned").await;
        let admin = context(&services, RequestAuthorization::AdminToken).await;

        // Any caller is covered, the admin token included.
        assert!(
            warn_role_outside_creator_prefix(&admin, &made, "team-b/ops")
                .await
                .unwrap()
        );
        // A role inside the prefix, a creator that is not listed and a user
        // nobody created are not.
        assert!(
            !warn_role_outside_creator_prefix(&admin, &made, "team-a/ops")
                .await
                .unwrap()
        );
        assert!(
            !warn_role_outside_creator_prefix(&admin, &made_by_other, "team-b/ops")
                .await
                .unwrap()
        );
        assert!(
            !warn_role_outside_creator_prefix(&admin, &unowned, "team-b/ops")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_limited_callers_own_account_is_not_covered() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc = insert_user(&db, "svc").await;
        let b = insert_role(&db, "team-b/ops").await;
        grant(&db, svc.id, &b).await;
        let session = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: svc.id,
            username: "svc".into(),
        });
        let ctx = context(&services, session).await;
        assert!(
            require_may_change_user(&ctx, "test", svc.id, UserChange::OwnedOnly)
                .await
                .is_ok()
        );
    }
}

/// Every admin route that changes a user's account carries the user-mutation
/// guard, which is what holds a limited caller to the users it may change.
#[cfg(test)]
mod user_route_guard_tests {
    #[test]
    fn every_mutating_route_under_a_user_has_the_guard() {
        let sources = [
            ("users.rs", include_str!("users.rs")),
            (
                "password_credentials.rs",
                include_str!("password_credentials.rs"),
            ),
            ("otp_credentials.rs", include_str!("otp_credentials.rs")),
            (
                "public_key_credentials.rs",
                include_str!("public_key_credentials.rs"),
            ),
            (
                "certificate_credentials.rs",
                include_str!("certificate_credentials.rs"),
            ),
            ("sso_credentials.rs", include_str!("sso_credentials.rs")),
        ];
        let mut checked = 0;
        for (file, source) in sources {
            let source = source.split("#[cfg(test)]").next().unwrap_or(source);
            for block in source.split("#[oai(").skip(1) {
                let attrs = block.split(")]").next().unwrap_or(block);
                let under_user = attrs.contains("path = \"/users/:");
                let mutating = ["\"post\"", "\"put\"", "\"patch\"", "\"delete\""]
                    .iter()
                    .any(|m| attrs.contains(&format!("method = {m}")));
                if under_user && mutating {
                    checked += 1;
                    assert!(
                        attrs.contains("guard_user_mutation")
                            || attrs.contains("guard_user_removal")
                            || attrs.contains("guard_user_role_add")
                            || attrs.contains("guard_user_role_remove")
                            || attrs.contains("guard_user_delete"),
                        "{file}: a mutating user route lacks the guard: {attrs}"
                    );
                }
            }
        }
        assert!(checked >= 20, "only {checked} routes found");
        // Only the role-add route may take a user with no roles.
        let allowing = include_str!("users.rs")
            .matches("transform = \"guard_user_role_add\"")
            .count();
        // Adding a role, and changing one (which can clear a revocation).
        assert_eq!(allowing, 2);
        // Only the route that revokes a role ignores the user's other roles.
        assert_eq!(
            include_str!("users.rs")
                .matches("transform = \"guard_user_role_remove\"")
                .count(),
            1
        );
        // Besides the role routes, only deleting a public key takes a user the
        // caller did not create.
        let removing: usize = [
            include_str!("users.rs"),
            include_str!("public_key_credentials.rs"),
            include_str!("password_credentials.rs"),
            include_str!("otp_credentials.rs"),
            include_str!("certificate_credentials.rs"),
            include_str!("sso_credentials.rs"),
        ]
        .iter()
        .map(|source| source.matches("transform = \"guard_user_removal\"").count())
        .sum();
        assert_eq!(removing, 1);
        // Deleting a user takes only a user the caller created.
        assert_eq!(
            include_str!("users.rs")
                .matches("transform = \"guard_user_delete\"")
                .count(),
            1
        );
    }
}

#[cfg(test)]
mod target_owner_tests {
    use sea_orm::{ActiveModelTrait, Set};
    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId, WarpgateError};
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::Target;

    use super::{
        UserChange, limited_caller_target_ids, limited_caller_target_names, owned_by,
        require_may_change_user, require_target_name_owned, require_target_owned,
        target_hidden_from_caller,
    };
    use crate::api::test_support::{
        context, insert_target, insert_user, insert_user_by, services, setup_db, user_token_for,
    };

    #[test]
    fn a_target_belongs_only_to_the_user_that_created_it() {
        let user = UserId(Uuid::new_v4());
        assert!(owned_by(user, Some(user)));
        assert!(!owned_by(user, Some(UserId(Uuid::new_v4()))));
        assert!(!owned_by(user, None));
        assert!(!owned_by(UserId(Uuid::nil()), None));
        assert!(!owned_by(UserId(Uuid::nil()), Some(UserId(Uuid::nil()))));
    }

    #[tokio::test]
    async fn ownership_is_held_only_against_a_limited_caller() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let own = insert_target(&db, "own").await;
        Target::ActiveModel {
            id: Set(own.id),
            creator_user_id: Set(Some(svc_id)),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        let foreign = insert_target(&db, "foreign").await;
        let missing = TargetId(Uuid::new_v4());

        let limited = context(&services, user_token_for("svc", svc_id)).await;
        assert!(require_target_owned(&limited, "t", own.id).await.is_ok());
        assert!(matches!(
            require_target_owned(&limited, "t", foreign.id).await,
            Err(WarpgateError::TargetNotOwned)
        ));
        // A target that does not exist is left to the route's own 404.
        assert!(require_target_owned(&limited, "t", missing).await.is_ok());
        assert!(
            require_target_name_owned(&limited, "t", "own")
                .await
                .is_ok()
        );
        assert!(matches!(
            require_target_name_owned(&limited, "t", "foreign").await,
            Err(WarpgateError::TargetNotOwned)
        ));
        // A name that is empty or matches no target is refused, not passed.
        for name in ["", "no-such-target"] {
            assert!(matches!(
                require_target_name_owned(&limited, "t", name).await,
                Err(WarpgateError::TargetNotOwned)
            ));
        }
        assert!(!target_hidden_from_caller(&limited, own.id).await.unwrap());
        assert!(
            target_hidden_from_caller(&limited, foreign.id)
                .await
                .unwrap()
        );
        assert!(target_hidden_from_caller(&limited, missing).await.unwrap());
        assert_eq!(
            limited_caller_target_ids(&limited).await.unwrap(),
            Some([own.id].into())
        );
        assert_eq!(
            limited_caller_target_names(&limited).await.unwrap(),
            Some(["own".to_owned()].into())
        );

        // A same-named user with another id does not inherit the target.
        let recreated = context(&services, user_token_for("svc", UserId(Uuid::new_v4()))).await;
        assert!(matches!(
            require_target_owned(&recreated, "t", own.id).await,
            Err(WarpgateError::TargetNotOwned)
        ));

        for auth in [
            RequestAuthorization::AdminToken,
            RequestAuthorization::ClusterPeer,
            user_token_for("other", UserId(Uuid::new_v4())),
        ] {
            let ctx = context(&services, auth).await;
            assert!(require_target_owned(&ctx, "t", foreign.id).await.is_ok());
            assert!(
                require_target_name_owned(&ctx, "t", "foreign")
                    .await
                    .is_ok()
            );
            assert!(
                require_target_name_owned(&ctx, "t", "no-such-target")
                    .await
                    .is_ok()
            );
            assert!(!target_hidden_from_caller(&ctx, foreign.id).await.unwrap());
            assert_eq!(limited_caller_target_ids(&ctx).await.unwrap(), None);
            assert_eq!(limited_caller_target_names(&ctx).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn a_limited_caller_changes_only_users_it_created() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(uuid::Uuid::new_v4());
        let own = insert_user_by(&db, "own", Some(svc_id)).await;
        let by_other = insert_user_by(&db, "by-other", Some(UserId(uuid::Uuid::new_v4()))).await;
        let unowned = insert_user(&db, "unowned").await;

        let limited = context(&services, user_token_for("svc", svc_id)).await;
        assert!(
            require_may_change_user(&limited, "t", own.id, UserChange::RoleAdd)
                .await
                .is_ok()
        );
        for user in [&by_other, &unowned] {
            assert!(matches!(
                require_may_change_user(&limited, "t", user.id, UserChange::OwnedOnly).await,
                Err(WarpgateError::UserNotOwned)
            ));
        }
        // A user recreated under the same name does not inherit the accounts.
        let recreated = context(
            &services,
            user_token_for("svc", UserId(uuid::Uuid::new_v4())),
        )
        .await;
        assert!(matches!(
            require_may_change_user(&recreated, "t", own.id, UserChange::OwnedOnly).await,
            Err(WarpgateError::UserNotOwned)
        ));
        // A user that does not exist is left to the route's own 404.
        assert!(
            require_may_change_user(
                &limited,
                "t",
                UserId(uuid::Uuid::new_v4()),
                UserChange::RoleAdd
            )
            .await
            .is_ok()
        );
        // Callers that are not limited change anyone.
        for auth in [
            RequestAuthorization::AdminToken,
            user_token_for("other", UserId(uuid::Uuid::new_v4())),
        ] {
            let ctx = context(&services, auth).await;
            for user in [&own, &by_other, &unowned] {
                assert!(
                    require_may_change_user(&ctx, "t", user.id, UserChange::RoleAdd)
                        .await
                        .is_ok()
                );
            }
        }
    }
}

/// Reading credentials, through the routes as they are served.
#[cfg(test)]
mod read_credentials_tests {
    use poem::Endpoint;
    use poem::http::StatusCode;
    use poem::test::TestClient;
    use sea_orm::{ActiveModelTrait, Set};
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_core::Services;
    use warpgate_db_entities::{PublicKeyCredential, TargetRoleAssignment};

    use crate::api::test_support::{
        api, grant, insert_role, insert_ssh_target, insert_user, insert_user_by, make_admin,
        services, setup_db, signed_in,
    };

    async fn add_key(services: &Services, user: UserId) {
        PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user),
            label: Set("laptop".into()),
            date_added: Set(None),
            last_used: Set(None),
            last_sso_at: Set(None),
            openssh_public_key: Set("ssh-ed25519 AAAA".into()),
        }
        .insert(&services.db)
        .await
        .unwrap();
    }

    async fn status(api: &TestClient<impl Endpoint>, user: UserId, list: &str) -> StatusCode {
        api.get(format!("/users/{user}/credentials/{list}"))
            .header("X-Warpgate-Token", "any")
            .send()
            .await
            .0
            .status()
    }

    const OTHER_LISTS: [&str; 4] = ["passwords", "otp", "sso", "certificates"];

    #[tokio::test]
    async fn a_limited_user_reads_credentials_only_of_users_it_may_change() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc = insert_user(&db, "svc").await;
        let root = insert_user(&db, "root").await;
        make_admin(&services, svc.id).await;
        make_admin(&services, root.id).await;
        let inside = insert_role(&db, "team-a/ops").await;
        let outside = insert_role(&db, "team-b/ops").await;
        let opens = insert_role(&db, "everyone").await;
        let target = insert_ssh_target(&db, "own", "10.0.0.1", None, Some(svc.id)).await;
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target.id),
            role_id: Set(opens.id),
        }
        .insert(&db)
        .await
        .unwrap();

        let made = insert_user_by(&db, "made", Some(svc.id)).await;
        grant(&services, &made, &inside).await;
        // Created by somebody else: only their public keys, and only while a
        // role ties them to the caller.
        let shared = insert_user(&db, "shared").await;
        grant(&services, &shared, &inside).await;
        grant(&services, &shared, &outside).await;
        let reaches = insert_user(&db, "reaches").await;
        grant(&services, &reaches, &opens).await;
        let stranger = insert_user(&db, "stranger").await;
        grant(&services, &stranger, &outside).await;
        let no_keys = insert_user(&db, "no-keys").await;
        for user in [&svc, &made, &shared, &reaches, &stranger] {
            add_key(&services, user.id).await;
        }

        let limited = api(&services, signed_in(&svc)).await;
        for (user, others, public_keys) in [
            (&svc, StatusCode::OK, StatusCode::OK),
            (&made, StatusCode::OK, StatusCode::OK),
            (&shared, StatusCode::FORBIDDEN, StatusCode::OK),
            (&reaches, StatusCode::FORBIDDEN, StatusCode::OK),
            (&stranger, StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
            (&no_keys, StatusCode::FORBIDDEN, StatusCode::OK),
        ] {
            for list in OTHER_LISTS {
                assert_eq!(
                    status(&limited, user.id, list).await,
                    others,
                    "{list} of {}",
                    user.username
                );
            }
            assert_eq!(
                status(&limited, user.id, "public-keys").await,
                public_keys,
                "public keys of {}",
                user.username
            );
        }

        for auth in [RequestAuthorization::AdminToken, signed_in(&root)] {
            let unlimited = api(&services, auth).await;
            for user in [&svc, &made, &shared, &reaches, &stranger, &no_keys] {
                for list in OTHER_LISTS.into_iter().chain(["public-keys"]) {
                    assert_eq!(status(&unlimited, user.id, list).await, StatusCode::OK);
                }
            }
        }
    }
}
