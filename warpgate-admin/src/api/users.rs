use poem::Request;
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, EntityTrait, ModelTrait,
    QueryFilter, QueryOrder, QuerySelect, QueryTrait, Set,
};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, AdminRole as AdminRoleConfig, RoleId, User as UserConfig, UserId,
    UserRequireCredentialsPolicy, UserSessionId, WarpgateError,
};
use warpgate_common_http::errors::{bad_request, invalid_field};
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_core::logging::{AuditEvent, format_related_ids};
use warpgate_core::login_protection::LoginProtectionService;
use warpgate_core::resources::{AdmittedSessions, audit};
use warpgate_core::{AccessChange, SessionsFilter};
use warpgate_db_entities::{
    AdminRole, PendingSessionClose, PendingUserClose, Role, TargetSession, Ticket, TicketRequest,
    User, UserAdminRoleAssignment, UserRoleAssignment, begin_write,
};

use super::{
    AdminContext, guard_user_delete, guard_user_mutation, guard_user_role_add,
    guard_user_role_remove,
};
use crate::api::common::{
    caller_prefix, case_insensitive_search, limited_sight, require_access_role_names,
    require_expiry_ahead, require_may_rename_user, require_not_role_limited,
    warn_role_outside_creator_prefix,
};

#[derive(Object)]
struct CreateUserRequest {
    username: String,
    description: Option<String>,
}

#[derive(Object)]
struct UserDataRequest {
    username: String,
    credential_policy: Option<UserRequireCredentialsPolicy>,
    description: Option<String>,
    rate_limit_bytes_per_second: Option<u32>,
    allowed_ip_ranges: Option<Vec<String>>,
}

#[derive(ApiResponse)]
enum GetUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserConfig>>),
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum CreateUserResponse {
    #[oai(status = 201)]
    Created(Json<UserConfig>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

/// All that a caller limited by `http.access_role_name_prefixes` learns about a
/// user out of its sight: enough to give someone a role by name.
fn name_only(user: User::Model) -> UserConfig {
    UserConfig {
        id: user.id,
        username: user.username,
        description: String::new(),
        credential_policy: None,
        rate_limit_bytes_per_second: None,
        ldap_server_id: None,
        allowed_ip_ranges: None,
    }
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(path = "/users", method = "get", operation_id = "get_users")]
    async fn api_get_all_users(
        &self,
        admin: AdminContext,
        search: poem_openapi::param::Query<Option<String>>,
    ) -> Result<GetUsersResponse, WarpgateError> {
        let db = &admin.services().db;

        let mut users = User::Entity::find().order_by_asc(User::Column::Username);

        if let Some(ref search) = *search {
            users = users.filter(case_insensitive_search(search, [User::Column::Username]));
        }

        let mut users = users.all(db).await.map_err(WarpgateError::from)?;
        let mut strangers = vec![];
        if let Some(sight) = limited_sight(&admin).await? {
            // The exact name finds anybody: a user is looked up by name before
            // it is given its first role.
            if let Some(ref name) = *search {
                strangers = User::Entity::find_by_username(db, name).await?;
                users.retain(|user| strangers.iter().all(|named| named.id != user.id));
                users.extend(strangers.iter().cloned());
            }
            users = sight.users_seen(db, users).await?;
            strangers.retain(|named| users.iter().all(|seen| seen.id != named.id));
        }

        let mut users: Vec<UserConfig> = users
            .into_iter()
            .map(UserConfig::try_from)
            .collect::<Result<Vec<UserConfig>, _>>()?;
        users.extend(strangers.into_iter().map(name_only));

        Ok(GetUsersResponse::Ok(Json(users)))
    }

    #[oai(path = "/users", method = "post", operation_id = "create_user")]
    async fn api_create_user(
        &self,
        admin: AdminContext,
        body: Json<CreateUserRequest>,
    ) -> Result<CreateUserResponse, WarpgateError> {
        admin.require(AdminPermission::UsersCreate)?;

        if body.username.is_empty() {
            return Ok(CreateUserResponse::BadRequest(invalid_field(
                "name",
                "username is empty",
            )));
        }

        if is_reserved_username(&body.username) {
            return Ok(CreateUserResponse::BadRequest(invalid_field(
                "username",
                RESERVED_USERNAME_MESSAGE,
            )));
        }

        let db = &admin.services().db;

        // Usernames are matched case-insensitively, so a name differing from an
        // existing one only by case is the same account. Rejected here to give a
        // field-level error rather than a bare unique-constraint failure.
        if User::Entity::username_taken(db, &body.username, None).await? {
            return Ok(CreateUserResponse::BadRequest(invalid_field(
                "username",
                "a user with this username already exists",
            )));
        }

        let values = User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(body.username.clone()),
            credential_policy: Set(serde_json::to_value(
                admin.parameters().await?.default_credential_policy()?,
            )?),
            description: Set(body.description.clone().unwrap_or_default()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            creator_user_id: Set(admin.auth.as_full_user().map(|user| user.user_id())),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        };

        let user = LoginProtectionService::insert_new_user(db, values).await?;
        let role_prefix = caller_prefix(&admin).await;
        on_user_created(
            db,
            &user,
            admin.auth.user_id(),
            admin.auth.username().map(String::as_str),
            role_prefix.as_deref(),
        )
        .await?;

        Ok(CreateUserResponse::Created(Json(user.try_into()?)))
    }
}

pub(crate) async fn on_user_created(
    db: &sea_orm::DatabaseConnection,
    user: &User::Model,
    actor_user_id: UserId,
    actor_username: Option<&str>,
    role_prefix: Option<&str>,
) -> Result<(), WarpgateError> {
    // A caller limited to a role-name prefix gives the new user only the
    // default roles inside that prefix.
    let mut default_roles = Role::Entity::get_default_roles(db).await?;
    if let Some(prefix) = role_prefix {
        default_roles.retain(|role| role.name.starts_with(prefix));
    }
    for role in &default_roles {
        UserRoleAssignment::Entity::idempotent_grant(db, user.id, role.id, None).await?;
    }

    AuditEvent::UserCreated {
        user_id: user.id,
        username: user.username.clone(),
        actor_user_id,
        actor_username: actor_username.map(str::to_owned),
    }
    .emit();

    for role in default_roles {
        AuditEvent::AccessRoleGranted {
            grantee_id: user.id,
            grantee_username: user.username.clone(),
            role_id: role.id,
            role_name: role.name,
            expires_at: None,
            actor_user_id,
            actor_username: actor_username.map(str::to_owned),
            related_access_roles: format_related_ids(&[role.id]),
        }
        .emit();
    }
    Ok(())
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum GetUserResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum UpdateUserResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

/// True when saving `new_ranges` as the calling admin's own allowed ranges
/// would no longer admit `client_ip`. `None` or an empty list means no
/// restriction, and an unknown client address cannot be judged.
fn edit_locks_out_caller(
    new_ranges: Option<&[ipnet::IpNet]>,
    client_ip: Option<std::net::IpAddr>,
) -> bool {
    let ranges: Option<Vec<warpgate_common::helpers::ipnet::WarpgateIpNet>> =
        new_ranges.map(|r| r.iter().copied().map(Into::into).collect());
    !warpgate_core::ip_allowed(ranges.as_ref(), client_ip)
}

/// The name an anonymous visitor of a public web target is recorded under.
const RESERVED_USERNAME: &str = "<public>";
const RESERVED_USERNAME_MESSAGE: &str = "this username is reserved";

/// Whether an account may not take this username: it would read as an
/// anonymous visitor in the session list and the audit log.
fn is_reserved_username(username: &str) -> bool {
    username.eq_ignore_ascii_case(RESERVED_USERNAME)
}

/// Whether saving `new_ranges` would change the user's allowed ranges from
/// the `stored` column value. An unset list and an empty one both mean no
/// restriction, so they are the same; order, repeats and host bits are not
/// significant. A stored value that cannot be read counts as changed.
fn allowed_ranges_changed(stored: &serde_json::Value, new_ranges: Option<&[ipnet::IpNet]>) -> bool {
    fn canonical(ranges: impl IntoIterator<Item = ipnet::IpNet>) -> Vec<ipnet::IpNet> {
        let mut ranges: Vec<_> = ranges.into_iter().map(|range| range.trunc()).collect();
        ranges.sort();
        ranges.dedup();
        ranges
    }

    let stored = if stored.is_null() {
        Ok(vec![])
    } else {
        serde_json::from_value::<Vec<String>>(stored.clone())
            .map_err(WarpgateError::from)
            .and_then(User::parse_allowed_ip_ranges)
            .map(canonical)
    };
    match stored {
        Ok(stored) => stored != canonical(new_ranges.unwrap_or_default().iter().copied()),
        Err(_) => true,
    }
}

/// Which of the two closes of a user's own sessions around the write of an
/// edit or a delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseStage {
    BeforeWrite,
    AfterWrite,
}

/// Closes the user's own sessions, for either stage. Returns the live ones
/// that were too busy to close; an error means that the database failed.
async fn close_own_sessions(
    services: &warpgate_core::Services,
    user_id: UserId,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    services
        .close_sessions_not_busy(&SessionsFilter::User { user_id })
        .await
}

/// Runs the close before the write. Only a database failure stops the change.
/// Live sessions that are too busy do not: they may not even be this user's
/// (one still signing in counts for every user), and the close after the write
/// and the row written with the change cover them.
async fn close_before_write<Fut>(user_id: UserId, close: Fut) -> Result<(), WarpgateError>
where
    Fut: std::future::Future<Output = Result<Vec<UserSessionId>, WarpgateError>>,
{
    let busy = close.await?;
    if !busy.is_empty() {
        warn!(sessions = busy.len(), %user_id, "Some live sessions were too busy to close before a change of the user; saving it, and closing them after");
    }
    Ok(())
}

/// Writes an admin's edit of `user`. When the edit changes the allowed IP
/// ranges or the username, the user's open sessions are closed, as deleting the
/// user does: once before the write, so a failure to end them in the database
/// leaves the edit unsaved and retryable ([`close_before_write`]), and again
/// once it is committed, so a login admitted
/// under the old ranges or name in between is closed too. A sign-in still in
/// progress is refused where it completes.
///
/// A new username takes the user's lockout and counted failed attempts along.
///
/// The user's pending-close row is written in the transaction of the edit, so
/// it exists exactly when the edit committed: a failure to write it fails the
/// edit, with nothing saved, and a node that stops after the commit leaves the
/// row for the next process's sweep. The second close then runs, and removes
/// the row when it succeeds. A failure of the second close cannot be retried
/// by the admin (the edit is saved), so the row stays for the expiry sweep and
/// the update succeeds. The same goes for live sessions still busy then.
///
/// The audit entry is written as soon as the edit has committed, before the
/// second close, so a close that fails (or a node that stops during it) cannot
/// lose it.
///
/// `close` runs the close for a stage; it is a parameter so tests can make a
/// chosen stage fail.
async fn save_user_update<F, Fut>(
    services: &warpgate_core::Services,
    changed_by: audit::ChangedBy,
    user: User::Model,
    body: &UserDataRequest,
    parsed_ranges: Option<Vec<ipnet::IpNet>>,
    close: F,
) -> Result<User::Model, WarpgateError>
where
    F: Fn(CloseStage) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<UserSessionId>, WarpgateError>>,
{
    let user_id = user.id;
    // A repeat of an edit whose follow-up close is still recorded (or whose
    // record cannot be read) closes now, whether or not the stored ranges
    // already match.
    let close_needed = user.username != body.username
        || allowed_ranges_changed(&user.allowed_ip_ranges, parsed_ranges.as_deref())
        || services.user_close_pending(user_id).await;

    let allowed_ip_ranges = match parsed_ranges {
        Some(ranges) => {
            serde_json::to_value(ranges.iter().map(ToString::to_string).collect::<Vec<_>>())
                .map_err(WarpgateError::from)?
        }
        None => serde_json::Value::Null,
    };

    if close_needed {
        close_before_write(user_id, close(CloseStage::BeforeWrite)).await?;
    }

    let mut model: User::ActiveModel = user.clone().into();

    model.username = Set(body.username.clone());
    model.description = Set(body.description.clone().unwrap_or_default());
    model.credential_policy =
        Set(serde_json::to_value(body.credential_policy.clone()).map_err(WarpgateError::from)?);
    model.rate_limit_bytes_per_second = Set(body.rate_limit_bytes_per_second.map(i64::from));
    model.allowed_ip_ranges = Set(allowed_ip_ranges);

    let txn = begin_write(&services.db).await?;
    // The first statement writes the user's own row, so concurrent changes of
    // one user serialise here, before this transaction reads anything.
    let updated = model.update(&txn).await?;
    LoginProtectionService::settle_username_change(&txn, &user.username, Some(&updated.username))
        .await?;
    // Last before the commit, so the row's time is not aged by the work above.
    let queued = if close_needed {
        Some(PendingUserClose::mark(&txn, user_id).await?)
    } else {
        None
    };
    txn.commit().await?;
    audit::updated(&services.db, changed_by, &user, &updated).await;

    if let Some(queued) = queued {
        services
            .settle_user_session_close(user_id, queued, close(CloseStage::AfterWrite).await)
            .await;
    }

    Ok(updated)
}

/// Deletes the user's records, then closes the sessions. `close` closes the
/// user's own sessions and runs before and after the commit; it is a parameter
/// so tests can make a chosen run fail.
///
/// The first close runs before anything is written, so a database failure
/// leaves the user in place and the admin can retry ([`close_before_write`]).
/// A login can land between it and the
/// commit, so the user's own sessions are closed again once the delete is
/// final. That second close cannot be retried by the admin (the user is gone),
/// so the delete's transaction records it ([`PendingUserClose`]) and a failure,
/// or a live session still busy then, leaves the record for the expiry sweep
/// instead of failing the request. The
/// sessions the user's tickets admitted are closed the same way
/// ([`warpgate_core::Services::close_admitted_sessions`]).
///
/// The `UserDeleted` audit event is emitted as soon as the delete has
/// committed, before any session is closed, so a close that fails (or a node
/// that stops during it) cannot lose it.
async fn delete_user_and_close<F, Fut>(
    services: &warpgate_core::Services,
    user: User::Model,
    actor_user_id: UserId,
    actor_username: Option<String>,
    close: F,
) -> Result<(), WarpgateError>
where
    F: Fn(CloseStage) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<UserSessionId>, WarpgateError>>,
{
    let (user_id, username) = (user.id, user.username.clone());
    close_before_write(user_id, close(CloseStage::BeforeWrite)).await?;

    let (admitted, queued) = delete_user_records(&services.db, user).await?;
    AuditEvent::UserDeleted {
        user_id,
        username,
        actor_user_id,
        actor_username,
    }
    .emit();
    // Both closes run even if one fails; neither failure loses the close.
    let admitted_result = services.close_admitted_sessions(admitted).await;
    services
        .settle_user_session_close(user_id, queued, close(CloseStage::AfterWrite).await)
        .await;
    admitted_result
}

/// Deletes `user` and every row that references it through a foreign key
/// without `ON DELETE CASCADE`, in one transaction, so the delete either
/// succeeds whole or leaves the user untouched.
///
/// The lockout and the failed attempts recorded under the username go too, so
/// they do not meet the next account of that name.
///
/// Tickets and ticket requests are among those rows: with ticket self-service
/// in use, a user who ever requested a ticket could otherwise never be
/// deleted. The target delete clears the same two tables for a target. A
/// ticket request is removed both by its own `user_id` and by the ticket it
/// produced, since `ticket_requests.ticket_id` also references `tickets`.
///
/// The user's own row is locked first and their tickets next, both before the
/// first read (a target delete locks its tickets the same way), and the open
/// sessions the tickets admitted are returned (and recorded for the close
/// sweep) for the caller to close once this has committed. The user's own
/// pending-close row is written in the same transaction, last before the
/// commit; its time is returned with them, for the caller to remove the row
/// once the close succeeded
/// ([`warpgate_core::Services::settle_user_session_close`]).
async fn delete_user_records(
    db: &DatabaseConnection,
    user: User::Model,
) -> Result<(AdmittedSessions, OffsetDateTime), WarpgateError> {
    let txn = begin_write(db).await?;
    // The first statement writes the user's own row, so concurrent changes
    // of one user serialise here, before this transaction reads anything.
    // Then the tickets, whose order after the user's row every path that
    // takes both keeps.
    User::lock_for_update(&txn, user.id).await?;
    Ticket::lock_all_for_user(&txn, user.id).await?;

    UserRoleAssignment::Entity::delete_many()
        .filter(UserRoleAssignment::Column::UserId.eq(user.id))
        .exec(&txn)
        .await?;

    UserAdminRoleAssignment::Entity::delete_many()
        .filter(UserAdminRoleAssignment::Column::UserId.eq(user.id))
        .exec(&txn)
        .await?;

    TicketRequest::Entity::delete_many()
        .filter(
            Condition::any()
                .add(TicketRequest::Column::UserId.eq(user.id))
                .add(
                    TicketRequest::Column::TicketId.in_subquery(
                        Ticket::Entity::find()
                            .select_only()
                            .column(Ticket::Column::Id)
                            .filter(Ticket::Column::UserId.eq(user.id))
                            .into_query(),
                    ),
                ),
        )
        .exec(&txn)
        .await?;

    let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
        &txn,
        Ticket::Column::UserId.eq(user.id),
    )
    .await?;
    PendingSessionClose::mark(&txn, &admitted).await?;
    Ticket::Entity::delete_many()
        .filter(Ticket::Column::UserId.eq(user.id))
        .exec(&txn)
        .await?;

    let (user_id, username) = (user.id, user.username.clone());
    user.delete(&txn).await?;
    LoginProtectionService::settle_username_change(&txn, &username, None).await?;
    // Last before the commit, so the time of the row is not aged by a wait for
    // the ticket lock or by the deletes above: the sweep leaves a row for a
    // few seconds, and the delete's own close must settle it within them.
    let queued = PendingUserClose::mark(&txn, user_id).await?;
    txn.commit().await?;
    Ok((AdmittedSessions(admitted), queued))
}

#[derive(ApiResponse)]
enum DeleteUserResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum UnlinkUserFromLdapResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),

    #[oai(status = 404)]
    NotFound,

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum AutoLinkUserToLdapResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),

    #[oai(status = 404)]
    NotFound,

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(path = "/users/:id", method = "get", operation_id = "get_user")]
    async fn api_get_user(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetUserResponse::NotFound);
        };

        if let Some(sight) = limited_sight(&admin).await?
            && !sight.sees_user(db, &user).await?
        {
            return Ok(GetUserResponse::Ok(Json(name_only(user))));
        }

        Ok(GetUserResponse::Ok(Json(user.try_into()?)))
    }

    #[oai(
        path = "/users/:id",
        method = "put",
        operation_id = "update_user",
        transform = "guard_user_mutation"
    )]
    async fn api_update_user(
        &self,
        req: &Request,
        admin: AdminContext,
        body: Json<UserDataRequest>,
        id: Path<UserId>,
    ) -> Result<UpdateUserResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateUserResponse::NotFound);
        };

        if body.username != user.username {
            require_may_rename_user(&admin, &user.username).await?;
        }

        if body.username.is_empty() {
            return Ok(UpdateUserResponse::BadRequest(invalid_field(
                "username",
                "username is empty",
            )));
        }

        // An account that already has the name may keep it.
        if body.username != user.username && is_reserved_username(&body.username) {
            return Ok(UpdateUserResponse::BadRequest(invalid_field(
                "username",
                RESERVED_USERNAME_MESSAGE,
            )));
        }

        // Excludes this account, so re-casing or keeping one's own name is fine.
        if User::Entity::username_taken(db, &body.username, Some(user.id)).await? {
            return Ok(UpdateUserResponse::BadRequest(invalid_field(
                "username",
                "another user already has this username",
            )));
        }

        let parsed_ranges = match body.allowed_ip_ranges.clone() {
            Some(ranges) => match User::parse_allowed_ip_ranges(ranges) {
                Ok(ranges) => Some(ranges),
                Err(WarpgateError::InvalidNetworkAddress(range)) => {
                    return Ok(UpdateUserResponse::BadRequest(invalid_field(
                        "allowed_ip_ranges",
                        &format!("not a valid IP network: {range}"),
                    )));
                }
                Err(error) => return Err(error),
            },
            None => None,
        };

        // An admin's own session and tokens are re-checked against their
        // ranges on every request, so a change that excludes the address
        // they are using would end their access with this very edit.
        if user.id == admin.auth.user_id()
            && edit_locks_out_caller(
                parsed_ranges.as_deref(),
                get_client_ip_addr(req, admin.services()).await,
            )
        {
            return Ok(UpdateUserResponse::BadRequest(invalid_field(
                "allowed_ip_ranges",
                "these ranges do not include the address this request comes from, \
                 so you would be signed out of your own account; \
                 add your current address or edit the ranges from another account",
            )));
        }

        let services = admin.services();
        let user_id = user.id;
        let updated = save_user_update(
            services,
            admin.changed_by(),
            user,
            &body,
            parsed_ranges,
            |_| close_own_sessions(services, user_id),
        )
        .await?;

        warpgate_core::rate_limiting::apply_new_rate_limits(
            &admin.services().rate_limiter_registry,
            &admin.services().state,
        )
        .await?;

        Ok(UpdateUserResponse::Ok(Json(updated.try_into()?)))
    }

    #[oai(
        path = "/users/:id",
        method = "delete",
        operation_id = "delete_user",
        transform = "guard_user_delete"
    )]
    async fn api_delete_user(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<DeleteUserResponse, WarpgateError> {
        admin.require(AdminPermission::UsersDelete)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteUserResponse::NotFound);
        };

        let services = admin.services();
        let user_id = user.id;
        delete_user_and_close(
            services,
            user,
            admin.auth.user_id(),
            admin.auth.username().cloned(),
            |_| close_own_sessions(services, user_id),
        )
        .await?;

        Ok(DeleteUserResponse::Deleted)
    }

    #[oai(
        path = "/users/:id/ldap-link/unlink",
        method = "post",
        operation_id = "unlink_user_from_ldap",
        transform = "guard_user_mutation"
    )]
    async fn api_unlink_user_from_ldap(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<UnlinkUserFromLdapResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UnlinkUserFromLdapResponse::NotFound);
        };

        if user.ldap_server_id.is_none() {
            return Ok(UnlinkUserFromLdapResponse::BadRequest(bad_request(
                "User is not linked to LDAP",
            )));
        }

        let mut model: User::ActiveModel = user.into();
        model.ldap_server_id = Set(None);
        model.ldap_object_uuid = Set(None);
        let user = model.update(db).await?;
        audit_ldap_link(&admin, &user);

        Ok(UnlinkUserFromLdapResponse::Ok(Json(user.try_into()?)))
    }

    #[oai(
        path = "/users/:id/ldap-link/auto-link",
        method = "post",
        operation_id = "auto_link_user_to_ldap",
        transform = "guard_user_mutation"
    )]
    async fn api_auto_link_user_to_ldap(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<AutoLinkUserToLdapResponse, WarpgateError> {
        use warpgate_db_entities::LdapServer;

        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(AutoLinkUserToLdapResponse::NotFound);
        };

        if user.ldap_server_id.is_some() {
            return Ok(AutoLinkUserToLdapResponse::BadRequest(bad_request(
                "User is already linked to LDAP",
            )));
        }

        let ldap_servers: Vec<LdapServer::Model> = LdapServer::Entity::find()
            .filter(LdapServer::Column::Enabled.eq(true))
            .all(db)
            .await?;

        if ldap_servers.is_empty() {
            return Ok(AutoLinkUserToLdapResponse::BadRequest(bad_request(
                "No enabled LDAP servers configured",
            )));
        }

        let username = &user.username;
        let mut ldap_server_id = None;
        let mut ldap_object_uuid = None;

        let crypto_level = super::ldap_servers::ldap_crypto_level(&admin).await?;
        for ldap_server in ldap_servers {
            let ldap_config = ldap_server.ldap_config(crypto_level)?;

            match warpgate_ldap::find_user_by_username(&ldap_config, username).await {
                Ok(Some(ldap_user)) => {
                    ldap_server_id = Some(ldap_server.id);
                    ldap_object_uuid = Some(ldap_user.object_uuid);
                    break;
                }
                Ok(None) => (),
                Err(e) => {
                    warn!("Error searching for LDAP user in {}: {e}", ldap_server.name);
                }
            }
        }

        if ldap_server_id.is_none() {
            return Ok(AutoLinkUserToLdapResponse::BadRequest(bad_request(
                format!("No LDAP user found with username: {username}"),
            )));
        }

        let mut model: User::ActiveModel = user.into();
        model.ldap_server_id = Set(ldap_server_id);
        model.ldap_object_uuid = Set(ldap_object_uuid);
        let user = model.update(db).await?;
        audit_ldap_link(&admin, &user);

        Ok(AutoLinkUserToLdapResponse::Ok(Json(user.try_into()?)))
    }
}

fn audit_ldap_link(admin: &AdminContext, user: &User::Model) {
    AuditEvent::UserLdapLinkChanged {
        user_id: user.id,
        username: user.username.clone(),
        ldap_server_id: user.ldap_server_id,
        actor_user_id: admin.auth.user_id(),
        actor_username: admin.auth.username().cloned(),
    }
    .emit();
}

// ========== User Role Assignment DTOs ==========

/// Response containing user role assignment with expiry info.
#[derive(Object, Clone, Debug)]
struct UserRoleAssignmentResponse {
    /// Role ID
    id: RoleId,
    /// Role name
    name: String,
    /// Role description
    description: String,
    /// When the role was granted
    granted_at: Option<OffsetDateTime>,
    /// When this role assignment expires (null = permanent)
    expires_at: Option<OffsetDateTime>,
    /// Whether this assignment has expired
    is_expired: bool,
    /// Whether this assignment is currently active (not expired, not revoked)
    is_active: bool,
}

/// Request to add a user role with optional expiry
#[derive(Object, Clone, Debug)]
struct AddUserRoleRequest {
    #[oai(default)]
    expires_at: Option<OffsetDateTime>,
}

/// Request to update user role expiry
#[derive(Object, Clone, Debug)]
struct UpdateUserRoleRequest {
    /// The new expiry timestamp, or null to remove expiry (make permanent)
    expires_at: Option<OffsetDateTime>,
}

#[derive(ApiResponse)]
enum GetUserRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserRoleAssignmentResponse>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetUserRoleResponse {
    #[oai(status = 200)]
    Ok(Json<UserRoleAssignmentResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AddUserRoleResponse {
    #[oai(status = 201)]
    Created(Json<UserRoleAssignmentResponse>),
    #[oai(status = 409)]
    AlreadyExists,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteUserRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum UpdateUserRoleResponse {
    #[oai(status = 200)]
    Ok(Json<UserRoleAssignmentResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetUserAdminRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AdminRoleConfig>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AddUserAdminRoleResponse {
    #[oai(status = 201)]
    Created,
    #[oai(status = 409)]
    AlreadyExists,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteUserAdminRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

pub struct RolesApi;

fn build_assignment_response(
    assignment: &UserRoleAssignment::Model,
    role: &Role::Model,
) -> UserRoleAssignmentResponse {
    UserRoleAssignmentResponse {
        id: role.id,
        name: role.name.clone(),
        description: role.description.clone(),
        granted_at: assignment.granted_at,
        expires_at: assignment.expires_at,
        is_expired: assignment.expired(),
        is_active: assignment.active(),
    }
}

#[OpenApi]
impl RolesApi {
    /// Get all role assignments for a user with expiry information
    #[oai(
        path = "/users/:id/roles",
        method = "get",
        operation_id = "get_user_roles"
    )]
    async fn api_get_user_roles(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserRolesResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(_user) = User::Entity::find_by_id(*id).one(db).await? else {
            return Ok(GetUserRolesResponse::NotFound);
        };

        let mut assignments = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(*id))
            .all(db)
            .await?;
        if let Some(sight) = limited_sight(&admin).await? {
            assignments.retain(|assignment| sight.sees_role(assignment.role_id));
        }

        let mut results = Vec::new();
        for assignment in assignments {
            let Some(role) = Role::Entity::find_by_id(assignment.role_id).one(db).await? else {
                continue;
            };
            results.push(build_assignment_response(&assignment, &role));
        }

        Ok(GetUserRolesResponse::Ok(Json(results)))
    }

    /// Get a single user role assignment with details
    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "get",
        operation_id = "get_user_role"
    )]
    async fn api_get_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
    ) -> Result<GetUserRoleResponse, WarpgateError> {
        let db = &admin.services().db;

        if limited_sight(&admin)
            .await?
            .is_some_and(|sight| !sight.sees_role(*role_id))
        {
            return Ok(GetUserRoleResponse::NotFound);
        }

        let Some(assignment) = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(id.0))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id.0))
            .one(db)
            .await?
        else {
            return Ok(GetUserRoleResponse::NotFound);
        };

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(GetUserRoleResponse::NotFound);
        };

        Ok(GetUserRoleResponse::Ok(Json(build_assignment_response(
            &assignment,
            &role,
        ))))
    }

    /// Add a role to a user with optional expiry
    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "post",
        operation_id = "add_user_role",
        transform = "guard_user_role_add"
    )]
    async fn api_add_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
        body: Json<Option<AddUserRoleRequest>>,
    ) -> Result<AddUserRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let db = &admin.services().db;
        let expires_at = body.0.and_then(|b| b.expires_at);

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(AddUserRoleResponse::NotFound);
        };

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(AddUserRoleResponse::AlreadyExists);
        };
        require_access_role_names(&admin, "add access role to user", &[&role.name]).await?;
        require_expiry_ahead(&admin, "add access role to user", expires_at).await?;

        let assignment =
            UserRoleAssignment::Entity::idempotent_grant(db, id.0, role_id.0, expires_at).await?;
        warn_role_outside_creator_prefix(&admin, &grantee, &role.name).await?;

        AuditEvent::AccessRoleGranted {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            role_id: role.id,
            role_name: role.name.clone(),
            // The stored expiry. A re-grant of an active assignment keeps the old one
            expires_at: assignment.expires_at,
            actor_user_id: admin.auth.user_id(),
            actor_username: admin.auth.username().cloned(),
            related_access_roles: format_related_ids(&[role.id]),
        }
        .emit();

        Ok(AddUserRoleResponse::Created(Json(
            build_assignment_response(&assignment, &role),
        )))
    }

    /// Remove a role from a user (soft delete - sets revoked_at)
    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "delete",
        operation_id = "delete_user_role",
        transform = "guard_user_role_remove"
    )]
    async fn api_delete_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
    ) -> Result<DeleteUserRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let db = &admin.services().db;

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteUserRoleResponse::NotFound);
        };

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(DeleteUserRoleResponse::NotFound);
        };
        require_access_role_names(&admin, "remove access role from user", &[&role.name]).await?;

        let Some(model) = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(id.0))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id.0))
            .one(db)
            .await?
        else {
            return Ok(DeleteUserRoleResponse::NotFound);
        };

        // Soft delete - set revoked_at
        let now = OffsetDateTime::now_utc();
        let mut model: UserRoleAssignment::ActiveModel = model.into();
        model.revoked_at = Set(Some(now));
        model.update(db).await?;

        AuditEvent::AccessRoleRevoked {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            role_id: role.id,
            role_name: role.name.clone(),
            actor_user_id: admin.auth.user_id(),
            actor_username: admin.auth.username().cloned(),
            related_access_roles: format_related_ids(&[role.id]),
        }
        .emit();

        // Sessions this role admitted end now rather than at the next sweep.
        admin
            .services()
            .close_sessions_no_longer_authorised(AccessChange::User(id.0))
            .await;

        Ok(DeleteUserRoleResponse::Deleted)
    }

    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "put",
        operation_id = "update_user_role",
        transform = "guard_user_role_add"
    )]
    async fn api_update_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
        body: Json<UpdateUserRoleRequest>,
    ) -> Result<UpdateUserRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let db = &admin.services().db;

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(UpdateUserRoleResponse::NotFound);
        };
        require_access_role_names(&admin, "change access role of user", &[&role.name]).await?;
        require_expiry_ahead(&admin, "change access role of user", body.expires_at).await?;

        let Some(assignment) = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(id.0))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id.0))
            .one(db)
            .await?
        else {
            return Ok(UpdateUserRoleResponse::NotFound);
        };

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateUserRoleResponse::NotFound);
        };

        let revocation_cleared = assignment.revoked_at.is_some();
        let mut model: UserRoleAssignment::ActiveModel = assignment.into();
        model.expires_at = Set(body.expires_at);
        // If renewing an expired role, clear revoked_at
        model.revoked_at = Set(None);
        let updated = model.update(db).await?;

        AuditEvent::AccessRoleExpiryChanged {
            grantee_id: grantee.id,
            grantee_username: grantee.username,
            role_id: role.id,
            role_name: role.name.clone(),
            expires_at: updated.expires_at,
            revocation_cleared,
            actor_user_id: admin.auth.user_id(),
            actor_username: admin.auth.username().cloned(),
        }
        .emit();

        // The new expiry may already have passed.
        admin
            .services()
            .close_sessions_no_longer_authorised(AccessChange::User(id.0))
            .await;

        Ok(UpdateUserRoleResponse::Ok(Json(build_assignment_response(
            &updated, &role,
        ))))
    }

    #[oai(
        path = "/users/:id/admin-roles",
        method = "get",
        operation_id = "get_user_admin_roles"
    )]
    async fn api_get_user_admin_roles(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserAdminRolesResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some((_, roles)) = User::Entity::find_by_id(*id)
            .find_with_related(AdminRole::Entity)
            .all(db)
            .await
            .map(|x| x.into_iter().next())
            .map_err(WarpgateError::from)?
        else {
            return Ok(GetUserAdminRolesResponse::NotFound);
        };

        Ok(GetUserAdminRolesResponse::Ok(Json(
            roles.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/users/:id/admin-roles/:role_id",
        method = "post",
        operation_id = "add_user_admin_role",
        transform = "guard_user_mutation"
    )]
    async fn api_add_user_admin_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<Uuid>,
    ) -> Result<AddUserAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        require_not_role_limited(&admin, "change a user's admin roles").await?;

        let db = &admin.services().db;

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(AddUserAdminRoleResponse::NotFound);
        };

        let Some(role) = AdminRole::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(AddUserAdminRoleResponse::NotFound);
        };

        if !warpgate_db_entities::UserAdminRoleAssignment::Entity::find()
            .filter(warpgate_db_entities::UserAdminRoleAssignment::Column::UserId.eq(id.0))
            .filter(
                warpgate_db_entities::UserAdminRoleAssignment::Column::AdminRoleId.eq(role_id.0),
            )
            .all(db)
            .await
            .map_err(WarpgateError::from)?
            .is_empty()
        {
            return Ok(AddUserAdminRoleResponse::AlreadyExists);
        }

        let values = warpgate_db_entities::UserAdminRoleAssignment::ActiveModel {
            user_id: Set(id.0),
            admin_role_id: Set(role_id.0),
        };

        values.insert(db).await.map_err(WarpgateError::from)?;

        AuditEvent::AdminRoleGranted {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            admin_role_id: role.id,
            admin_role_name: role.name.clone(),
            actor_user_id: admin.auth.user_id(),
            actor_username: admin.auth.username().cloned(),
            related_admin_roles: format_related_ids(&[role.id]),
        }
        .emit();

        Ok(AddUserAdminRoleResponse::Created)
    }

    #[oai(
        path = "/users/:id/admin-roles/:role_id",
        method = "delete",
        operation_id = "delete_user_admin_role",
        transform = "guard_user_mutation"
    )]
    async fn api_delete_user_admin_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<Uuid>,
    ) -> Result<DeleteUserAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;
        require_not_role_limited(&admin, "change a user's admin roles").await?;

        let db = &admin.services().db;

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteUserAdminRoleResponse::NotFound);
        };

        let Some(role) = AdminRole::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(DeleteUserAdminRoleResponse::NotFound);
        };

        let Some(model) = warpgate_db_entities::UserAdminRoleAssignment::Entity::find()
            .filter(warpgate_db_entities::UserAdminRoleAssignment::Column::UserId.eq(id.0))
            .filter(
                warpgate_db_entities::UserAdminRoleAssignment::Column::AdminRoleId.eq(role_id.0),
            )
            .one(db)
            .await
            .map_err(WarpgateError::from)?
        else {
            return Ok(DeleteUserAdminRoleResponse::NotFound);
        };

        model.delete(db).await.map_err(WarpgateError::from)?;

        AuditEvent::AdminRoleRevoked {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            admin_role_id: role.id,
            admin_role_name: role.name.clone(),
            actor_user_id: admin.auth.user_id(),
            actor_username: admin.auth.username().cloned(),
            related_admin_roles: format_related_ids(&[role.id]),
        }
        .emit();

        Ok(DeleteUserAdminRoleResponse::Deleted)
    }
}

#[cfg(test)]
mod own_range_tests {
    use super::*;

    #[test]
    fn own_range_edit_must_keep_the_callers_address() {
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        let nets =
            |v: &[&str]| -> Vec<ipnet::IpNet> { v.iter().map(|x| x.parse().unwrap()).collect() };

        // No restriction, or an empty list.
        assert!(!edit_locks_out_caller(None, ip("192.0.2.5")));
        assert!(!edit_locks_out_caller(Some(&[]), ip("192.0.2.5")));
        // Range that includes the caller.
        assert!(!edit_locks_out_caller(
            Some(&nets(&["192.0.2.0/24"])),
            ip("192.0.2.5")
        ));
        assert!(!edit_locks_out_caller(
            Some(&nets(&["10.0.0.0/8", "192.0.2.5/32"])),
            ip("192.0.2.5")
        ));
        // Range that excludes the caller.
        assert!(edit_locks_out_caller(
            Some(&nets(&["10.0.0.0/8"])),
            ip("192.0.2.5")
        ));
        assert!(edit_locks_out_caller(
            Some(&nets(&["2001:db8::/32"])),
            ip("192.0.2.5")
        ));
        // IPv4-mapped IPv6 address is matched as IPv4.
        assert!(!edit_locks_out_caller(
            Some(&nets(&["192.0.2.0/24"])),
            ip("::ffff:192.0.2.5")
        ));
        // Unknown caller address cannot be judged.
        assert!(!edit_locks_out_caller(Some(&nets(&["10.0.0.0/8"])), None));
    }
}

#[cfg(test)]
mod role_prefix_tests {
    use sea_orm::DatabaseConnection;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_role, insert_user, services, setup_db, user_token,
    };

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::AccessRoleOutsidePrefix(_)))
    }

    fn limited_action<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::AccessRolePrefixLimited))
    }

    async fn assigned(db: &DatabaseConnection, user: UserId, role: RoleId) -> bool {
        UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(user))
            .filter(UserRoleAssignment::Column::RoleId.eq(role))
            .filter(UserRoleAssignment::Column::RevokedAt.is_null())
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn a_limited_user_assigns_only_roles_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let grantee = insert_user(&db, "alice").await;
        let inside = insert_role(&db, "team-a/ops").await;
        let outside = insert_role(&db, "team-b/ops").await;
        let api = RolesApi;

        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &api.api_add_user_role(limited, Path(grantee.id), Path(outside.id), Json(None))
                .await
        ));
        assert!(!assigned(&db, grantee.id, outside.id).await);
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            api.api_add_user_role(limited, Path(grantee.id), Path(inside.id), Json(None))
                .await
                .is_ok()
        );
        assert!(assigned(&db, grantee.id, inside.id).await);

        // An unlimited caller assigns the outside role; the limited user can neither
        // revoke it nor change its expiry.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            api.api_add_user_role(admin, Path(grantee.id), Path(outside.id), Json(None))
                .await
                .is_ok()
        );
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &api.api_delete_user_role(limited, Path(grantee.id), Path(outside.id))
                .await
        ));
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &api.api_update_user_role(
                limited,
                Path(grantee.id),
                Path(outside.id),
                Json(UpdateUserRoleRequest { expires_at: None })
            )
            .await
        ));
        assert!(assigned(&db, grantee.id, outside.id).await);

        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            api.api_update_user_role(
                limited,
                Path(grantee.id),
                Path(inside.id),
                Json(UpdateUserRoleRequest { expires_at: None })
            )
            .await
            .is_ok()
        );
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            api.api_delete_user_role(limited, Path(grantee.id), Path(inside.id))
                .await
                .is_ok()
        );
        assert!(!assigned(&db, grantee.id, inside.id).await);

        // Not limited: an unlisted user and the admin token revoke the outside role.
        let other = admin_as(&services, user_token("someone-else")).await;
        assert!(
            api.api_delete_user_role(other, Path(grantee.id), Path(outside.id))
                .await
                .is_ok()
        );
        assert!(!assigned(&db, grantee.id, outside.id).await);
    }

    #[tokio::test]
    async fn a_limited_session_user_is_held_to_the_prefix_too() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc = insert_user(&db, "svc").await;
        let grantee = insert_user(&db, "alice").await;
        let outside = insert_role(&db, "team-b/ops").await;

        let session =
            RequestAuthorization::Session(warpgate_common_http::SessionAuthorization::User {
                user_id: svc.id,
                username: "svc".into(),
            });
        let limited = admin_as(&services, session).await;
        assert!(refused(
            &RolesApi
                .api_add_user_role(limited, Path(grantee.id), Path(outside.id), Json(None))
                .await
        ));
    }

    #[tokio::test]
    async fn a_limited_user_cannot_change_admin_roles() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let grantee = insert_user(&db, "alice").await;
        let admin_role = Uuid::new_v4();
        let api = RolesApi;

        let limited = admin_as(&services, user_token("svc")).await;
        assert!(limited_action(
            &api.api_add_user_admin_role(limited, Path(grantee.id), Path(admin_role))
                .await
        ));
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(limited_action(
            &api.api_delete_user_admin_role(limited, Path(grantee.id), Path(admin_role))
                .await
        ));
        // Not limited: the request goes on and finds no such admin role.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            api.api_add_user_admin_role(admin, Path(grantee.id), Path(admin_role))
                .await,
            Ok(AddUserAdminRoleResponse::NotFound)
        ));
    }

    #[tokio::test]
    async fn a_limited_user_cannot_rename_a_limited_user() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc = insert_user(&db, "svc").await;
        let other = insert_user(&db, "alice").await;
        let detail = DetailApi;

        let rename = |name: &str| {
            Json(UserDataRequest {
                username: name.into(),
                credential_policy: None,
                description: None,
                rate_limit_bytes_per_second: None,
                allowed_ip_ranges: None,
            })
        };
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(limited_action(
            &detail
                .api_update_user(
                    &Request::builder().finish(),
                    limited,
                    rename("svc2"),
                    Path(svc.id)
                )
                .await
        ));
        let stored = User::Entity::find_by_id(svc.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.username, "svc");
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            detail
                .api_update_user(
                    &Request::builder().finish(),
                    limited,
                    rename("alice2"),
                    Path(other.id)
                )
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod user_owner_tests {
    use poem_openapi::types::ParseFromJSON;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::common::{UserChange, require_may_change_user};
    use crate::api::password_credentials::{
        CreatePasswordCredentialResponse, ListApi as PasswordApi, NewPasswordCredential,
    };
    use crate::api::test_support::{admin_as, insert_role, services, setup_db, user_token_for};

    #[tokio::test]
    async fn a_limited_user_creates_a_user_grants_an_inside_role_and_sets_a_password() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let role = insert_role(&db, "team-a/ops").await;

        let created = ListApi
            .api_create_user(
                admin_as(&services, svc()).await,
                Json(CreateUserRequest {
                    username: "vm-user".into(),
                    description: None,
                }),
            )
            .await
            .unwrap();
        let CreateUserResponse::Created(Json(user)) = created else {
            panic!("user not created");
        };
        let stored = User::Entity::find_by_id(user.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.creator_user_id, Some(svc_id));

        // The guard every route under /users/:id runs before its handler.
        let admin = admin_as(&services, svc()).await;
        require_may_change_user(&admin, "add role", user.id, UserChange::RoleAdd)
            .await
            .unwrap();
        RolesApi
            .api_add_user_role(admin, Path(user.id), Path(role.id), Json(None))
            .await
            .unwrap();
        assert!(
            UserRoleAssignment::Entity::find()
                .filter(UserRoleAssignment::Column::UserId.eq(user.id))
                .filter(UserRoleAssignment::Column::RoleId.eq(role.id))
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );

        let admin = admin_as(&services, svc()).await;
        require_may_change_user(&admin, "set password", user.id, UserChange::OwnedOnly)
            .await
            .unwrap();
        let body = NewPasswordCredential::parse_from_json(Some(
            serde_json::json!({"password": "Correct-Horse-Battery-9!x"}),
        ))
        .ok()
        .unwrap();
        let result = PasswordApi
            .api_create(admin, Json(body), Path(user.id))
            .await
            .unwrap();
        assert!(matches!(
            result,
            CreatePasswordCredentialResponse::Created(_)
        ));

        // The same account is out of reach for another limited caller, and
        // for a user of the same name recreated with a new id.
        for other in [UserId(Uuid::new_v4()), UserId(Uuid::new_v4())] {
            let admin = admin_as(&services, user_token_for("svc", other)).await;
            assert!(matches!(
                require_may_change_user(&admin, "set password", user.id, UserChange::OwnedOnly)
                    .await,
                Err(WarpgateError::UserNotOwned)
            ));
        }
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            require_may_change_user(&admin, "set password", user.id, UserChange::OwnedOnly)
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod username_tests {
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, insert_user, services, setup_db};

    async fn create(services: &warpgate_core::Services, name: &str) -> CreateUserResponse {
        ListApi
            .api_create_user(
                admin_as(services, RequestAuthorization::AdminToken).await,
                Json(CreateUserRequest {
                    username: name.into(),
                    description: None,
                }),
            )
            .await
            .unwrap()
    }

    async fn rename(
        services: &warpgate_core::Services,
        user: &User::Model,
        name: &str,
    ) -> UpdateUserResponse {
        DetailApi
            .api_update_user(
                &Request::default(),
                admin_as(services, RequestAuthorization::AdminToken).await,
                Json(UserDataRequest {
                    username: name.into(),
                    credential_policy: None,
                    description: None,
                    rate_limit_bytes_per_second: None,
                    allowed_ip_ranges: None,
                }),
                Path(user.id),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_name_taken_in_another_case_is_refused() {
        for (existing, clashing) in [
            ("alice", "Alice"),
            ("Alice", "alice"),
            ("émile", "Émile"),
            ("Émile", "émile"),
        ] {
            let db = setup_db().await;
            let services = services(&db, &[]).await;
            let user = insert_user(&db, existing).await;
            let other = insert_user(&db, "bob").await;

            assert!(
                matches!(
                    create(&services, clashing).await,
                    CreateUserResponse::BadRequest(_)
                ),
                "created {clashing:?} next to {existing:?}"
            );
            assert!(
                matches!(
                    rename(&services, &other, clashing).await,
                    UpdateUserResponse::BadRequest(_)
                ),
                "renamed to {clashing:?} next to {existing:?}"
            );
            // Its own name in another case is free to take.
            let UpdateUserResponse::Ok(Json(renamed)) = rename(&services, &user, clashing).await
            else {
                panic!("{existing:?} could not become {clashing:?}");
            };
            assert_eq!(renamed.username, clashing);
        }
    }

    #[tokio::test]
    async fn a_new_user_starts_without_old_failed_attempts() {
        use sea_orm::PaginatorTrait;
        use warpgate_db_entities::FailedLoginAttempt;

        let db = setup_db().await;
        let services = services(&db, &[]).await;
        FailedLoginAttempt::ActiveModel {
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
        assert!(matches!(
            create(&services, "Carol").await,
            CreateUserResponse::Created(_)
        ));
        let attempts = FailedLoginAttempt::Entity::find();
        assert_eq!(attempts.count(&db).await.unwrap(), 0);
    }

    /// The admin API token separates two accounts of one name: once one of them
    /// is renamed, each name stands for one account again.
    #[tokio::test]
    async fn the_admin_token_renames_an_account_whose_name_clashes() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let first = insert_user(&db, "Émile").await;
        let second = insert_user(&db, "émile").await;
        assert!(
            User::Entity::resolve_username(&db, "émile")
                .await
                .unwrap()
                .is_none()
        );

        assert!(matches!(
            rename(&services, &first, "emile2").await,
            UpdateUserResponse::Ok(_)
        ));
        for (name, id) in [("émile", second.id), ("emile2", first.id)] {
            let user = User::Entity::resolve_username(&db, name).await.unwrap();
            assert_eq!(user.map(|user| user.id), Some(id), "{name}");
        }
    }
}

#[cfg(test)]
mod default_role_tests {
    use sea_orm::DatabaseConnection;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::Role;

    use super::*;
    use crate::api::test_support::{admin_as, insert_role, services, setup_db, user_token};

    async fn set_default(db: &DatabaseConnection, role: &Role::Model) {
        let mut model: Role::ActiveModel = role.clone().into();
        model.is_default = Set(true);
        model.update(db).await.unwrap();
    }

    async fn role_names_of(db: &DatabaseConnection, username: &str) -> Vec<String> {
        let user = User::Entity::find()
            .filter(User::Column::Username.eq(username))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        let mut names = vec![];
        for assignment in UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(user.id))
            .all(db)
            .await
            .unwrap()
        {
            let role = Role::Entity::find_by_id(assignment.role_id)
                .one(db)
                .await
                .unwrap()
                .unwrap();
            names.push(role.name);
        }
        names.sort();
        names
    }

    fn new_user(name: &str) -> Json<CreateUserRequest> {
        Json(CreateUserRequest {
            username: name.into(),
            description: None,
        })
    }

    #[tokio::test]
    async fn a_user_created_by_a_limited_user_gets_only_default_roles_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let inside = insert_role(&db, "team-a/base").await;
        let outside = insert_role(&db, "team-b/base").await;
        set_default(&db, &inside).await;
        set_default(&db, &outside).await;

        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            ListApi
                .api_create_user(limited, new_user("made-by-limited"))
                .await
                .is_ok()
        );
        assert_eq!(role_names_of(&db, "made-by-limited").await, ["team-a/base"]);

        for (name, auth) in [
            ("made-by-token", RequestAuthorization::AdminToken),
            ("made-by-other", user_token("someone-else")),
        ] {
            let admin = admin_as(&services, auth).await;
            assert!(ListApi.api_create_user(admin, new_user(name)).await.is_ok());
            assert_eq!(
                role_names_of(&db, name).await,
                ["team-a/base", "team-b/base"]
            );
        }
    }
}

#[cfg(test)]
mod update_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sea_orm::{ConnectionTrait, DatabaseConnection, IntoActiveModel, PaginatorTrait};
    use tokio::sync::Mutex;
    use warpgate_common::Protocol;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_core::test_clock::run_on_paused_clock;
    use warpgate_core::{
        Services, SessionHandle, State, UserSessionStateInit, WarpgateServerHandle,
    };

    use super::delete_tests::{insert_user, open_session, session_ended};
    use super::*;
    use crate::api::test_support::{services, setup_db};

    const ADMIN: audit::ChangedBy = audit::ChangedBy::Admin(UserId(Uuid::nil()), None);

    fn edit(username: &str, ranges: Option<&[&str]>) -> UserDataRequest {
        UserDataRequest {
            username: username.into(),
            credential_policy: None,
            description: None,
            rate_limit_bytes_per_second: None,
            allowed_ip_ranges: ranges.map(|r| r.iter().map(ToString::to_string).collect()),
        }
    }

    async fn save(
        services: &Services,
        user: User::Model,
        body: &UserDataRequest,
    ) -> Result<User::Model, WarpgateError> {
        let ranges = match body.allowed_ip_ranges.clone() {
            Some(ranges) => Some(User::parse_allowed_ip_ranges(ranges)?),
            None => None,
        };
        let user_id = user.id;
        save_user_update(services, ADMIN, user, body, ranges, |_| {
            close_own_sessions(services, user_id)
        })
        .await
    }

    /// Like `save`, but the close at `failing` fails; the stages reached are
    /// recorded in order. A failing after-write close first opens a session
    /// for the user, as a login landing between the two closes would, and
    /// returns its id.
    async fn save_failing_close(
        services: &Services,
        user: User::Model,
        body: &UserDataRequest,
        failing: CloseStage,
    ) -> (
        Result<User::Model, WarpgateError>,
        Vec<CloseStage>,
        Option<UserSessionId>,
    ) {
        let ranges =
            Some(User::parse_allowed_ip_ranges(body.allowed_ip_ranges.clone().unwrap()).unwrap());
        let user_id = user.id;
        let stages = std::sync::Mutex::new(vec![]);
        let late = std::sync::Mutex::new(None);
        let (db, late_user) = (services.db.clone(), user.clone());
        let result = save_user_update(services, ADMIN, user, body, ranges, |stage| {
            stages.lock().unwrap().push(stage);
            let fail = stage == failing;
            let (db, late_user, late) = (&db, &late_user, &late);
            async move {
                if fail {
                    if stage == CloseStage::AfterWrite {
                        *late.lock().unwrap() = Some(open_session(db, Some(late_user)).await);
                    }
                    return Err(WarpgateError::InvalidNetworkAddress("injected".into()));
                }
                close_own_sessions(services, user_id).await
            }
        })
        .await;
        (
            result,
            stages.into_inner().unwrap(),
            late.into_inner().unwrap(),
        )
    }

    #[test]
    fn only_a_real_change_of_the_ranges_counts_as_a_change() {
        let nets =
            |v: &[&str]| -> Vec<ipnet::IpNet> { v.iter().map(|x| x.parse().unwrap()).collect() };
        let stored = |v: &[&str]| serde_json::json!(v);
        let null = serde_json::Value::Null;

        // Same list, in any order, with repeats, or with host bits set.
        assert!(!allowed_ranges_changed(
            &stored(&["10.0.0.0/8", "192.0.2.0/24"]),
            Some(&nets(&["10.0.0.0/8", "192.0.2.0/24"])),
        ));
        assert!(!allowed_ranges_changed(
            &stored(&["10.0.0.0/8", "192.0.2.0/24"]),
            Some(&nets(&["192.0.2.0/24", "10.0.0.0/8", "10.0.0.0/8"])),
        ));
        assert!(!allowed_ranges_changed(
            &stored(&["192.0.2.0/24"]),
            Some(&nets(&["192.0.2.7/24"])),
        ));
        // Unset and empty both mean no restriction.
        assert!(!allowed_ranges_changed(&null, None));
        assert!(!allowed_ranges_changed(&null, Some(&[])));
        assert!(!allowed_ranges_changed(&stored(&[]), None));

        // Anything that changes who is admitted.
        assert!(allowed_ranges_changed(&null, Some(&nets(&["10.0.0.0/8"]))));
        assert!(allowed_ranges_changed(&stored(&["10.0.0.0/8"]), None));
        assert!(allowed_ranges_changed(&stored(&["10.0.0.0/8"]), Some(&[])));
        assert!(allowed_ranges_changed(
            &stored(&["10.0.0.0/8"]),
            Some(&nets(&["10.0.0.0/16"])),
        ));
        assert!(allowed_ranges_changed(
            &stored(&["10.0.0.0/8"]),
            Some(&nets(&["10.0.0.0/8", "192.0.2.0/24"])),
        ));
        assert!(allowed_ranges_changed(
            &stored(&["10.0.0.0/8", "192.0.2.0/24"]),
            Some(&nets(&["10.0.0.0/8"])),
        ));
        // A stored value that cannot be read is replaced, so it counts.
        assert!(allowed_ranges_changed(
            &serde_json::json!("garbage"),
            Some(&nets(&["10.0.0.0/8"])),
        ));
        assert!(allowed_ranges_changed(&stored(&["not a network"]), None));
    }

    /// An edit that changes the allowed ranges ends the user's open sessions,
    /// whichever way the ranges change, and no one else's.
    #[tokio::test]
    async fn changing_a_users_allowed_ranges_closes_their_sessions() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let bob = insert_user(&db, "bob").await;

        let mut alice = alice;
        for (stored_before, ranges) in [
            // Restricting a user who had no restriction.
            (None, Some(&["10.0.0.0/8"][..])),
            // Narrowing, widening and replacing.
            (Some(&["10.0.0.0/8"][..]), Some(&["10.1.0.0/16"][..])),
            (
                Some(&["10.1.0.0/16"][..]),
                Some(&["10.0.0.0/8", "192.0.2.0/24"][..]),
            ),
            (
                Some(&["10.0.0.0/8", "192.0.2.0/24"][..]),
                Some(&["198.51.100.0/24"][..]),
            ),
            // Lifting the restriction.
            (Some(&["198.51.100.0/24"][..]), None),
        ] {
            let alice_session = open_session(&db, Some(&alice)).await;
            let bob_session = open_session(&db, Some(&bob)).await;

            let saved = save(&services, alice.clone(), &edit("alice", ranges))
                .await
                .unwrap();

            assert!(
                session_ended(&db, alice_session).await,
                "{stored_before:?} -> {ranges:?} left the user's session open"
            );
            assert!(
                !session_ended(&db, bob_session).await,
                "{stored_before:?} -> {ranges:?} closed another user's session"
            );
            match ranges {
                Some(ranges) => assert_eq!(saved.allowed_ip_ranges, serde_json::json!(ranges)),
                None => assert!(saved.allowed_ip_ranges.is_null()),
            }
            // The close succeeded, so the row written with the edit is gone.
            assert!(PendingUserClose::pending(&db).await.unwrap().is_empty());
            alice = saved;
        }
    }

    /// An edit that leaves the allowed ranges and the username as they are keeps
    /// the user's sessions, whatever else it changes.
    #[tokio::test]
    async fn an_update_that_keeps_the_ranges_and_the_name_leaves_sessions_open() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let alice = save(
            &services,
            alice,
            &edit("alice", Some(&["10.0.0.0/8", "192.0.2.0/24"])),
        )
        .await
        .unwrap();
        let session = open_session(&db, Some(&alice)).await;

        // The same ranges, with other fields changed.
        let mut body = edit("alice", Some(&["10.0.0.0/8", "192.0.2.0/24"]));
        body.description = Some("changed".into());
        body.rate_limit_bytes_per_second = Some(1000);
        let alice = save(&services, alice, &body).await.unwrap();
        assert_eq!(alice.description, "changed");
        assert!(!session_ended(&db, session).await);

        // The same ranges listed in another order.
        let alice = save(
            &services,
            alice,
            &edit("alice", Some(&["192.0.2.0/24", "10.0.0.0/8"])),
        )
        .await
        .unwrap();
        assert!(!session_ended(&db, session).await);

        // A user with no restriction who stays unrestricted.
        let bob = insert_user(&db, "bob").await;
        let bob_session = open_session(&db, Some(&bob)).await;
        save(&services, bob, &edit("bob", None)).await.unwrap();
        assert!(!session_ended(&db, bob_session).await);

        // And the first change after all that still closes it.
        save(&services, alice, &edit("alice", None)).await.unwrap();
        assert!(session_ended(&db, session).await);
    }

    /// A rename ends the user's open sessions, a change of case included, and
    /// no one else's.
    #[tokio::test]
    async fn a_rename_closes_the_users_sessions() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let mut alice = insert_user(&db, "alice").await;
        let bob = insert_user(&db, "bob").await;
        let bob_session = open_session(&db, Some(&bob)).await;

        for name in ["alice2", "Alice2"] {
            let session = open_session(&db, Some(&alice)).await;
            alice = save(&services, alice, &edit(name, None)).await.unwrap();
            assert_eq!(alice.username, name);
            assert!(session_ended(&db, session).await, "{name}");
            assert!(!services.user_close_pending(alice.id).await);
        }
        assert!(!session_ended(&db, bob_session).await);
    }

    /// A lockout stays with its account through a rename, is not met by the
    /// next account of the old name, and goes with a deleted account.
    #[tokio::test]
    async fn a_lockout_follows_a_rename_and_ends_with_a_delete() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let mut params = warpgate_db_entities::Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        params.login_protection_enabled = Set(true);
        params.lp_user_max_attempts = Set(2);
        params.update(&db).await.unwrap();
        let locked = async |name: &str| {
            services
                .login_protection
                .check_user_locked(name)
                .await
                .unwrap()
                .is_some()
        };
        for _ in 0..2 {
            services
                .login_protection
                .note_failed_login(
                    "192.0.2.1".parse().unwrap(),
                    "alice",
                    warpgate_common::Protocol::Http,
                    "password",
                )
                .await;
        }
        assert!(locked("alice").await);

        let alice = save(&services, alice, &edit("alice2", None)).await.unwrap();
        insert_user(&db, "alice").await;
        assert!(locked("alice2").await);
        assert!(!locked("alice").await);

        let _admitted = delete_user_records(&db, alice).await.unwrap();
        insert_user(&db, "alice2").await;
        assert!(!locked("alice2").await);
        assert_eq!(
            warpgate_db_entities::FailedLoginAttempt::Entity::find()
                .count(&db)
                .await
                .unwrap(),
            0
        );
    }

    /// A failing close before the write aborts the edit: nothing is written,
    /// the second close is never attempted, no row is left, and the sessions
    /// stay for a retry.
    #[tokio::test]
    async fn a_failing_close_before_the_write_aborts_the_update() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let session = open_session(&db, Some(&alice)).await;

        let (result, stages, _) = save_failing_close(
            &services,
            alice.clone(),
            &edit("alice", Some(&["10.0.0.0/8"])),
            CloseStage::BeforeWrite,
        )
        .await;

        assert!(result.is_err());
        assert_eq!(stages, vec![CloseStage::BeforeWrite]);
        let stored = User::Entity::find_by_id(alice.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.allowed_ip_ranges.is_null());
        assert!(!session_ended(&db, session).await);
        assert!(PendingUserClose::pending(&db).await.unwrap().is_empty());
    }

    /// A failing close after the write does not fail the edit: it is saved,
    /// the row written with it stays for the sweep, and the sweep closes every
    /// open session of the user.
    #[tokio::test]
    async fn a_failing_close_after_the_write_leaves_the_row_and_the_update_succeeds() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let bob = insert_user(&db, "bob").await;
        let bob_session = open_session(&db, Some(&bob)).await;

        let (result, stages, late) = save_failing_close(
            &services,
            alice.clone(),
            &edit("alice", Some(&["10.0.0.0/8"])),
            CloseStage::AfterWrite,
        )
        .await;

        let saved = result.unwrap();
        assert_eq!(
            stages,
            vec![CloseStage::BeforeWrite, CloseStage::AfterWrite]
        );
        assert_eq!(saved.allowed_ip_ranges, serde_json::json!(["10.0.0.0/8"]));
        // The session that landed between the two closes is covered too.
        let session = late.unwrap();
        assert_eq!(
            PendingUserClose::pending(&db).await.unwrap(),
            vec![alice.id]
        );
        assert!(!session_ended(&db, session).await);

        // The first sweep closes the session but keeps the row for one more
        // sweep, in case a session still opening was missed.
        services.retry_pending_closes().await;
        assert!(session_ended(&db, session).await);
        assert!(!session_ended(&db, bob_session).await);
        assert_eq!(
            PendingUserClose::pending(&db).await.unwrap(),
            vec![alice.id]
        );
        age_pending_rows(&db).await;
        services.retry_pending_closes().await;
        assert!(PendingUserClose::pending(&db).await.unwrap().is_empty());
    }

    /// Counts how often a live session was closed.
    struct Closes(Arc<AtomicUsize>);

    impl SessionHandle for Closes {
        fn close(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A session live on this node, of `user` when given.
    async fn live_session(
        services: &Services,
        user: Option<&User::Model>,
    ) -> (
        Arc<Mutex<WarpgateServerHandle>>,
        UserSessionId,
        Arc<AtomicUsize>,
    ) {
        let closes = Arc::new(AtomicUsize::new(0));
        let handle = State::register_node_local_user_session(
            &services.state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(Closes(closes.clone())),
            },
        )
        .await
        .unwrap();
        let id = handle.lock().await.user_session_id();
        if let Some(user) = user {
            handle
                .lock()
                .await
                .set_user_info(AuthStateUserInfo {
                    id: user.id,
                    username: user.username.clone(),
                })
                .await
                .unwrap();
        }
        (handle, id, closes)
    }

    /// Runs `change` of alice while a live session without a user is busy: it
    /// succeeds, her own session is closed, and her row stays until a sweep
    /// after the busy session is free again.
    async fn assert_goes_ahead_of_a_busy_session<F, Fut>(change: F)
    where
        F: Fn(Services, User::Model) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let (_own_handle, own, own_closes) = live_session(&services, Some(&alice)).await;
        let (nameless_handle, nameless, nameless_closes) = live_session(&services, None).await;
        let nameless_state = nameless_handle.lock().await.user_session_state().clone();
        let busy = nameless_state.lock().await;

        run_on_paused_clock(&db, change(services.clone(), alice.clone())).await;
        assert!(session_ended(&db, own).await);
        assert!(own_closes.load(Ordering::SeqCst) > 0);
        assert_eq!(
            PendingUserClose::pending(&db).await.unwrap(),
            [alice.id],
            "the close is still to be finished"
        );

        // However old the row is, it stays while the session is busy.
        age_pending_rows(&db).await;
        let sweeping = services.clone();
        run_on_paused_clock(&db, async move { sweeping.retry_pending_closes().await }).await;
        assert_eq!(PendingUserClose::pending(&db).await.unwrap(), [alice.id]);

        drop(busy);
        services.retry_pending_closes().await;
        assert!(PendingUserClose::pending(&db).await.unwrap().is_empty());
        // It turned out to be nobody's.
        assert!(!session_ended(&db, nameless).await);
        assert_eq!(nameless_closes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_range_change_goes_ahead_of_a_busy_session() {
        assert_goes_ahead_of_a_busy_session(|services, alice| async move {
            let body = edit("alice", Some(&["10.0.0.0/8"]));
            let saved = save(&services, alice, &body).await.unwrap();
            assert_eq!(saved.allowed_ip_ranges, serde_json::json!(["10.0.0.0/8"]));
            // Nor does the row that is still there stop the next edit.
            assert!(services.user_close_pending(saved.id).await);
            save(&services, saved, &body).await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn a_rename_goes_ahead_of_a_busy_session() {
        assert_goes_ahead_of_a_busy_session(|services, alice| async move {
            let saved = save(&services, alice, &edit("alicia", None)).await.unwrap();
            assert_eq!(saved.username, "alicia");
        })
        .await;
    }

    #[tokio::test]
    async fn a_delete_goes_ahead_of_a_busy_session() {
        assert_goes_ahead_of_a_busy_session(|services, alice| async move {
            let user_id = alice.id;
            delete_user_and_close(&services, alice, UserId(Uuid::new_v4()), None, |_| {
                close_own_sessions(&services, user_id)
            })
            .await
            .unwrap();
            let left = User::Entity::find_by_id(user_id).one(&services.db).await;
            assert!(left.unwrap().is_none());
        })
        .await;
    }

    /// Alice's own live session is busy through a change of her ranges: it
    /// has ended in the database by then, and the sweep closes it once it is
    /// free.
    #[tokio::test]
    async fn the_users_own_busy_session_is_closed_by_the_sweep() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let (handle, id, closes) = live_session(&services, Some(&alice)).await;
        let state = handle.lock().await.user_session_state().clone();
        let busy = state.lock().await;

        let saving = services.clone();
        run_on_paused_clock(&db, async move {
            save(&saving, alice, &edit("alice", Some(&["10.0.0.0/8"])))
                .await
                .unwrap();
        })
        .await;
        assert!(session_ended(&db, id).await);
        assert_eq!(closes.load(Ordering::SeqCst), 0);

        drop(busy);
        services.retry_pending_closes().await;
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    /// Pushes the queue rows back in time, as if written long ago.
    async fn age_pending_rows(db: &DatabaseConnection) {
        PendingUserClose::Entity::update_many()
            .col_expr(
                PendingUserClose::Column::Queued,
                sea_orm::sea_query::Expr::value(
                    OffsetDateTime::now_utc() - time::Duration::hours(1),
                ),
            )
            .exec(db)
            .await
            .unwrap();
    }

    /// The row is written in the transaction of the edit: when it cannot be
    /// written the edit fails with it and nothing is saved, not even the
    /// fields that have nothing to do with the close.
    #[tokio::test]
    async fn an_update_whose_row_cannot_be_written_is_not_saved() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        db.execute_unprepared("DROP TABLE pending_user_closes")
            .await
            .unwrap();

        let (result, stages, _) = save_failing_close(
            &services,
            alice.clone(),
            &edit("alice-renamed", Some(&["10.0.0.0/8"])),
            CloseStage::AfterWrite,
        )
        .await;

        assert!(
            matches!(result, Err(WarpgateError::DatabaseError(_))),
            "expected the database error of the row write"
        );
        // The second close is never reached: there is no committed edit to close for.
        assert_eq!(stages, vec![CloseStage::BeforeWrite]);
        let stored = User::Entity::find_by_id(alice.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.username, "alice");
        assert!(stored.allowed_ip_ranges.is_null());
    }

    /// How many times the deletion of this user was audited.
    fn user_deleted_events(user_id: UserId) -> usize {
        let id = user_id.to_string();
        warpgate_core::recordings::test_support::log_events()
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                event
                    .get("_type")
                    .is_some_and(|kind| kind.starts_with("UserDeleted"))
                    && event.get("user_id") == Some(&id)
            })
            .count()
    }

    /// The same for a delete: when the row cannot be written, the user is not
    /// deleted, and nothing is audited as deleted.
    #[tokio::test]
    async fn a_delete_whose_row_cannot_be_written_deletes_nothing() {
        // Before any event: a callsite first reached with no subscriber is
        // never seen by one installed later.
        warpgate_core::recordings::test_support::log_events();
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        // A delete that succeeds is recorded, so the zero below means that the
        // failed one was not audited, not that nothing is being recorded.
        let bob = insert_user(&db, "bob").await;
        let bob_id = bob.id;
        delete_user_and_close(&services, bob, UserId(Uuid::new_v4()), None, |_| async {
            Ok(vec![])
        })
        .await
        .unwrap();
        assert_eq!(user_deleted_events(bob_id), 1);
        db.execute_unprepared("DROP TABLE pending_user_closes")
            .await
            .unwrap();

        let result = delete_user_and_close(
            &services,
            alice.clone(),
            UserId(Uuid::new_v4()),
            None,
            |_| async { Ok(vec![]) },
        )
        .await;

        assert!(
            matches!(result, Err(WarpgateError::DatabaseError(_))),
            "expected the database error of the row write"
        );
        assert!(
            User::Entity::find_by_id(alice.id)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(user_deleted_events(alice.id), 0);
    }

    /// A queue that cannot be read counts as pending, so an edit that leaves
    /// the ranges and the name as they are still closes the user's sessions first. It cannot
    /// then record the close, so it fails and saves nothing.
    #[tokio::test]
    async fn an_unreadable_queue_counts_as_pending() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let session = open_session(&db, Some(&alice)).await;
        assert!(!services.user_close_pending(alice.id).await);

        db.execute_unprepared("DROP TABLE pending_user_closes")
            .await
            .unwrap();
        assert!(services.user_close_pending(alice.id).await);

        let mut body = edit("alice", None);
        body.description = Some("changed".into());
        let result = save(&services, alice.clone(), &body).await;
        assert!(matches!(result, Err(WarpgateError::DatabaseError(_))));
        assert!(session_ended(&db, session).await);
        let stored = User::Entity::find_by_id(alice.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.description, "");
    }

    /// A restart loses everything in memory; the row written with the edit
    /// still lets the next process's sweep end the user's session.
    #[tokio::test]
    async fn a_recorded_row_survives_a_restart() {
        let db = setup_db().await;
        let before = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let session = open_session(&db, Some(&alice)).await;
        PendingUserClose::mark(&db, alice.id).await.unwrap();
        drop(before);

        let after = services(&db, &[]).await;
        after.retry_pending_closes().await;
        assert!(session_ended(&db, session).await);
    }

    /// The node stops after the edit committed and before its close returned,
    /// so nothing after the commit ran: the row written with the edit is all
    /// the next process has, and its sweep ends the session.
    #[tokio::test]
    async fn an_update_cut_short_after_the_commit_is_closed_by_the_next_process() {
        let db = setup_db().await;
        let before = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let session = open_session(&db, Some(&alice)).await;
        let body = edit("alice", Some(&["10.0.0.0/8"]));
        let ranges =
            Some(User::parse_allowed_ip_ranges(body.allowed_ip_ranges.clone().unwrap()).unwrap());

        let cut_short = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            save_user_update(
                &before,
                ADMIN,
                alice.clone(),
                &body,
                ranges,
                |stage| async move {
                    if stage == CloseStage::AfterWrite {
                        std::future::pending::<()>().await;
                    }
                    Ok(vec![])
                },
            ),
        )
        .await;
        assert!(cut_short.is_err(), "the close was meant to never return");
        drop(before);

        let stored = User::Entity::find_by_id(alice.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.allowed_ip_ranges, serde_json::json!(["10.0.0.0/8"]));
        assert!(!session_ended(&db, session).await);

        let after = services(&db, &[]).await;
        after.retry_pending_closes().await;
        assert!(session_ended(&db, session).await);
    }

    /// Repeating an edit whose close failed closes the user's sessions even
    /// though the stored ranges already match, and then removes the row.
    #[tokio::test]
    async fn a_repeated_update_forces_the_close_that_failed() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;

        let (result, _, late) = save_failing_close(
            &services,
            alice.clone(),
            &edit("alice", Some(&["10.0.0.0/8"])),
            CloseStage::AfterWrite,
        )
        .await;
        let saved = result.unwrap();
        let session = late.unwrap();
        assert!(services.user_close_pending(alice.id).await);

        // The ranges now match the stored ones.
        save(&services, saved, &edit("alice", Some(&["10.0.0.0/8"])))
            .await
            .unwrap();
        assert!(session_ended(&db, session).await);
        assert!(PendingUserClose::pending(&db).await.unwrap().is_empty());
    }

    /// MySQL fixes a transaction's snapshot at its first read, so a change of
    /// the user that waits on another change's lock after a read would not see
    /// that change's records. The edit's first write is therefore the user's
    /// own row, with no read before it in the transaction.
    #[tokio::test]
    async fn an_update_writes_the_user_row_before_it_reads_anything() {
        let db = setup_db().await;
        let mut services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = log.clone();
        services.db.set_metric_callback(move |info| {
            sink.lock().unwrap().push(info.statement.sql.clone());
        });
        let body = edit("alice-renamed", Some(&["10.0.0.0/8"]));
        let ranges =
            Some(User::parse_allowed_ip_ranges(body.allowed_ip_ranges.clone().unwrap()).unwrap());

        save_user_update(&services, ADMIN, alice, &body, ranges, |_| async {
            Ok(vec![])
        })
        .await
        .unwrap();

        let statements: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|sql| !sql.starts_with("BEGIN") && !sql.starts_with("SAVEPOINT"))
            .cloned()
            .collect();
        assert!(
            statements[0].starts_with(r#"UPDATE "users""#),
            "{statements:#?}"
        );
    }
}

#[cfg(test)]
mod delete_tests {
    use std::sync::Arc;

    use sea_orm::DatabaseConnection;
    use warpgate_common::{TargetId, TargetSessionId, UserSessionId};
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::Ticket::TicketOrigin;
    use warpgate_db_entities::TicketRequest::TicketRequestStatus;
    use warpgate_db_entities::{Target, UserSession};

    use super::*;
    use crate::api::test_support::{services, setup_db};

    pub(super) async fn insert_user(db: &DatabaseConnection, username: &str) -> User::Model {
        User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap()
    }

    async fn insert_target(db: &DatabaseConnection) -> TargetId {
        let id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(id),
            name: Set(format!("web-{id}")),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({})),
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
        id
    }

    async fn insert_ticket(db: &DatabaseConnection, user_id: UserId, target_id: TargetId) -> Uuid {
        let id = Uuid::new_v4();
        Ticket::ActiveModel {
            id: Set(id),
            secret_hash: Set("not-a-real-hash".into()),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            uses_left: Set(None),
            origin: Set(TicketOrigin::AdminApproved),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn insert_request(
        db: &DatabaseConnection,
        user_id: UserId,
        target_id: TargetId,
        status: TicketRequestStatus,
        ticket_id: Option<Uuid>,
        resolved_by_user_id: Option<UserId>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        TicketRequest::ActiveModel {
            id: Set(id),
            user_id: Set(user_id),
            target_id: Set(target_id),
            requested_duration_seconds: Set(None),
            description: Set(String::new()),
            status: Set(status),
            resolved_by_user_id: Set(resolved_by_user_id),
            ticket_id: Set(ticket_id),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(None),
            deny_reason: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    /// An open user session, of `user` when given.
    pub(super) async fn open_session(
        db: &DatabaseConnection,
        user: Option<&User::Model>,
    ) -> UserSessionId {
        let id = UserSessionId(Uuid::new_v4());
        UserSession::ActiveModel {
            id: Set(id),
            username: Set(user.map(|user| user.username.clone())),
            user_id: Set(user.map(|user| user.id)),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("SSH".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
            closed: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    /// An open session another user opened with `ticket_id`.
    async fn open_session_under(
        db: &DatabaseConnection,
        target_id: TargetId,
        ticket_id: Uuid,
    ) -> UserSessionId {
        let id = open_session(db, None).await;
        TargetSession::ActiveModel {
            id: Set(TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(id),
            target_snapshot: Set(r#"{"name":"web"}"#.into()),
            target_id: Set(target_id),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            ticket_id: Set(Some(ticket_id)),
            node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    pub(super) async fn session_ended(db: &DatabaseConnection, id: UserSessionId) -> bool {
        UserSession::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .ended
            .is_some()
    }

    /// A user who has used ticket self-service (an approved request with its
    /// ticket, a pending one, a denied one) can be deleted, and the delete
    /// takes exactly that user's tickets and ticket requests with it.
    #[tokio::test]
    async fn deleting_a_user_removes_their_tickets_and_ticket_requests() {
        let db = setup_db().await;
        let target_id = insert_target(&db).await;
        let alice = insert_user(&db, "alice").await;
        let bob = insert_user(&db, "bob").await;

        let alice_ticket = insert_ticket(&db, alice.id, target_id).await;
        let mut alice_requests = vec![
            insert_request(
                &db,
                alice.id,
                target_id,
                TicketRequestStatus::Approved,
                Some(alice_ticket),
                None,
            )
            .await,
        ];
        for status in [TicketRequestStatus::Pending, TicketRequestStatus::Denied] {
            alice_requests.push(insert_request(&db, alice.id, target_id, status, None, None).await);
        }

        // Bob's rows survive, including a request that alice resolved:
        // `resolved_by_user_id` is a record, not a reference that blocks.
        let bob_ticket = insert_ticket(&db, bob.id, target_id).await;
        let bob_request = insert_request(
            &db,
            bob.id,
            target_id,
            TicketRequestStatus::Approved,
            Some(bob_ticket),
            Some(alice.id),
        )
        .await;

        // A request that points at one of alice's tickets goes too, whoever
        // filed it: `ticket_requests.ticket_id` references `tickets`.
        alice_requests.push(
            insert_request(
                &db,
                bob.id,
                target_id,
                TicketRequestStatus::Approved,
                Some(alice_ticket),
                None,
            )
            .await,
        );

        let alice_id = alice.id;
        let _admitted = delete_user_records(&db, alice).await.unwrap();

        assert!(
            User::Entity::find_by_id(alice_id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            Ticket::Entity::find_by_id(alice_ticket)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        for id in alice_requests {
            assert!(
                TicketRequest::Entity::find_by_id(id)
                    .one(&db)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        assert!(
            User::Entity::find_by_id(bob.id)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            Ticket::Entity::find_by_id(bob_ticket)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            TicketRequest::Entity::find_by_id(bob_request)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Deleting a user closes both the user's own sessions and the sessions
    /// their tickets admitted.
    #[tokio::test]
    async fn deleting_a_user_closes_their_own_and_their_tickets_sessions() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let target_id = insert_target(&db).await;
        let alice = insert_user(&db, "alice").await;
        let own = open_session(&db, Some(&alice)).await;
        let ticket = insert_ticket(&db, alice.id, target_id).await;
        let admitted = open_session_under(&db, target_id, ticket).await;
        let unrelated = open_session(&db, None).await;

        let user_id = alice.id;
        delete_user_and_close(&services, alice, UserId(Uuid::new_v4()), None, |_| {
            close_own_sessions(&services, user_id)
        })
        .await
        .unwrap();

        assert!(session_ended(&db, own).await);
        assert!(session_ended(&db, admitted).await);
        assert!(!session_ended(&db, unrelated).await);
        assert!(PendingUserClose::pending(&db).await.unwrap().is_empty());
        assert!(PendingSessionClose::pending(&db).await.unwrap().is_empty());
    }

    /// A login lands between the first close and the commit, the second close
    /// fails, and the node restarts: the delete still succeeds, and the next
    /// process (nothing in memory) closes the late session from the row the
    /// delete wrote.
    /// Every mark of a user is later than the one before, whatever the clock
    /// says, so the close of an earlier change leaves the row of a later one.
    #[tokio::test]
    async fn a_close_keeps_the_row_of_a_later_change() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = UserId(Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        let first = PendingUserClose::mark_at(&db, alice, now).await.unwrap();
        let second = PendingUserClose::mark_at(&db, alice, now).await.unwrap();
        let earlier = now - time::Duration::hours(1);
        let third = PendingUserClose::mark_at(&db, alice, earlier)
            .await
            .unwrap();
        assert!(first < second && second < third);

        for (queued, pending) in [(first, vec![alice]), (second, vec![alice]), (third, vec![])] {
            services
                .settle_user_session_close(alice, queued, Ok(vec![]))
                .await;
            assert_eq!(PendingUserClose::pending(&db).await.unwrap(), pending);
        }
    }

    /// The process stops while it closes the sessions, after the delete has
    /// committed: the audit entry is already emitted, and the next process
    /// closes what the delete left open.
    #[tokio::test]
    async fn a_delete_cut_short_after_the_commit_is_audited_and_closed_by_the_next_process() {
        let events = warpgate_core::recordings::test_support::log_events();
        let db = setup_db().await;
        let before = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let session = open_session(&db, Some(&alice)).await;
        let user_id = alice.id;

        let closing = tokio::sync::Notify::new();
        let delete = delete_user_and_close(&before, alice, UserId(Uuid::new_v4()), None, |stage| {
            let closing = &closing;
            async move {
                if matches!(stage, CloseStage::AfterWrite) {
                    closing.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(vec![])
            }
        });
        tokio::select! {
            _ = delete => panic!("the close was meant to never return"),
            () = closing.notified() => {}
        }
        drop(before);

        assert!(
            User::Entity::find_by_id(user_id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        let id = user_id.to_string();
        let audited = events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                event
                    .get("_type")
                    .is_some_and(|kind| kind.starts_with("UserDeleted"))
                    && event.get("user_id") == Some(&id)
            })
            .count();
        assert_eq!(audited, 1);
        assert!(!session_ended(&db, session).await);

        let after = services(&db, &[]).await;
        after.retry_pending_closes().await;
        assert!(session_ended(&db, session).await);
    }

    #[tokio::test]
    async fn a_failed_close_is_retried_by_the_next_process() {
        let db = setup_db().await;
        let before = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let early = open_session(&db, Some(&alice)).await;
        let late = Arc::new(std::sync::Mutex::new(None));

        let user_id = alice.id;
        let alice_row = alice.clone();
        delete_user_and_close(&before, alice, UserId(Uuid::new_v4()), None, |stage| {
            let (before, db, late, alice) = (&before, &db, late.clone(), &alice_row);
            async move {
                match stage {
                    CloseStage::BeforeWrite => {
                        let busy = close_own_sessions(before, user_id).await?;
                        *late.lock().unwrap() = Some(open_session(db, Some(alice)).await);
                        Ok(busy)
                    }
                    CloseStage::AfterWrite => {
                        Err(WarpgateError::InconsistentState("close failed".into()))
                    }
                }
            }
        })
        .await
        .unwrap();
        let late = late.lock().unwrap().unwrap();
        assert!(session_ended(&db, early).await);
        assert!(!session_ended(&db, late).await);
        assert_eq!(PendingUserClose::pending(&db).await.unwrap(), vec![user_id]);
        drop(before);

        let after = services(&db, &[]).await;
        after.retry_pending_closes().await;
        assert!(session_ended(&db, late).await);
    }

    /// MySQL fixes a transaction's snapshot at its first read, so a change of
    /// the user that waits on another change's lock after a read would not see
    /// that change's records. The delete's first statement is therefore the
    /// write of the user's own row, and its tickets are next.
    #[tokio::test]
    async fn a_delete_writes_the_user_row_before_it_reads_anything() {
        let db = setup_db().await;
        let alice = insert_user(&db, "alice").await;
        let mut logged = db.clone();
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = log.clone();
        logged.set_metric_callback(move |info| {
            sink.lock().unwrap().push(info.statement.sql.clone());
        });

        let _admitted = delete_user_records(&logged, alice).await.unwrap();

        let statements: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|sql| !sql.starts_with("BEGIN") && !sql.starts_with("SAVEPOINT"))
            .cloned()
            .collect();
        assert!(
            statements[0].starts_with(r#"UPDATE "users""#),
            "{statements:#?}"
        );
        assert!(
            statements[1].starts_with(r#"UPDATE "tickets""#),
            "{statements:#?}"
        );
    }
}

#[cfg(test)]
mod user_rule_tests {
    use time::OffsetDateTime;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::{AdminRole, Role};

    use super::*;
    use crate::api::common::{UserChange, require_may_change_user};
    use crate::api::test_support::{
        admin_as, insert_role, insert_user_by, services, user_token_for,
    };

    const ALL: [UserChange; 4] = [
        UserChange::OwnedOnly,
        UserChange::OwnedOrInPrefix,
        UserChange::RoleAdd,
        UserChange::RoleRemove,
    ];

    struct Fixture {
        db: DatabaseConnection,
        services: warpgate_core::Services,
        svc_id: UserId,
    }

    impl Fixture {
        async fn new() -> Self {
            let db = crate::api::test_support::setup_db().await;
            let services = services(&db, &[("svc", "team-a/")]).await;
            Self {
                db,
                services,
                svc_id: UserId(Uuid::new_v4()),
            }
        }

        async fn user(&self, name: &str, owned: bool) -> User::Model {
            let creator = if owned { Some(self.svc_id) } else { None };
            insert_user_by(&self.db, name, creator).await
        }

        async fn grant(&self, user: &User::Model, role: &str) -> Role::Model {
            let role = match Role::Entity::find()
                .filter(Role::Column::Name.eq(role))
                .one(&self.db)
                .await
                .unwrap()
            {
                Some(role) => role,
                None => insert_role(&self.db, role).await,
            };
            UserRoleAssignment::Entity::idempotent_grant(&self.db, user.id, role.id, None)
                .await
                .unwrap();
            role
        }

        async fn revoke(&self, user: &User::Model, role: &Role::Model) {
            let mut model: UserRoleAssignment::ActiveModel =
                UserRoleAssignment::Entity::find_by_id((user.id, role.id))
                    .one(&self.db)
                    .await
                    .unwrap()
                    .unwrap()
                    .into();
            model.revoked_at = Set(Some(OffsetDateTime::now_utc()));
            model.update(&self.db).await.unwrap();
        }

        async fn grant_admin_role(&self, user: &User::Model) {
            let id = Uuid::new_v4();
            AdminRole::ActiveModel {
                id: Set(id),
                name: Set("adm".into()),
                description: Set(String::new()),
                targets_create: Set(false),
                targets_edit: Set(false),
                targets_delete: Set(false),
                users_create: Set(false),
                users_edit: Set(false),
                users_delete: Set(false),
                access_roles_create: Set(false),
                access_roles_edit: Set(false),
                access_roles_delete: Set(false),
                access_roles_assign: Set(false),
                sessions_view: Set(false),
                sessions_terminate: Set(false),
                approve_sessions: Set(false),
                recordings_view: Set(false),
                tickets_create: Set(false),
                tickets_delete: Set(false),
                config_edit: Set(false),
                admin_roles_manage: Set(false),
                ticket_requests_manage: Set(false),
                ..Default::default()
            }
            .insert(&self.db)
            .await
            .unwrap();
            warpgate_db_entities::UserAdminRoleAssignment::ActiveModel {
                user_id: Set(user.id),
                admin_role_id: Set(id),
            }
            .insert(&self.db)
            .await
            .unwrap();
        }

        async fn check(&self, user: &User::Model, change: UserChange) -> Result<(), WarpgateError> {
            let admin = admin_as(&self.services, user_token_for("svc", self.svc_id)).await;
            require_may_change_user(&admin, "test", user.id, change).await
        }

        async fn assert_all(&self, user: &User::Model, expected: [bool; 4]) {
            for (change, allowed) in ALL.into_iter().zip(expected) {
                let got = self.check(user, change).await;
                assert_eq!(got.is_ok(), allowed, "{change:?}: {got:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_user_with_only_in_prefix_roles_that_the_caller_did_not_create() {
        let f = Fixture::new().await;
        let user = f.user("stranger", false).await;
        f.grant(&user, "team-a/ops").await;
        // Role calls and removals pass the role rule; record and credential
        // additions stay with the creator.
        f.assert_all(&user, [false, true, true, true]).await;
        assert!(matches!(
            f.check(&user, UserChange::OwnedOnly).await,
            Err(WarpgateError::UserNotOwned)
        ));
    }

    #[tokio::test]
    async fn a_role_outside_the_prefix_stops_every_change_but_a_role_change() {
        let f = Fixture::new().await;
        // One role inside and one outside: only the role calls pass.
        let mixed = f.user("mixed", false).await;
        f.grant(&mixed, "team-a/ops").await;
        f.grant(&mixed, "team-b/ops").await;
        f.assert_all(&mixed, [false, false, true, true]).await;
        assert!(matches!(
            f.check(&mixed, UserChange::OwnedOrInPrefix).await,
            Err(WarpgateError::AccessRoleOutsidePrefix(_))
        ));

        let outside = f.user("outside", false).await;
        f.grant(&outside, "team-b/only").await;
        f.assert_all(&outside, [false, false, true, true]).await;

        let admin = f.user("admin", false).await;
        f.grant(&admin, "team-a/ops").await;
        f.grant(&admin, "team-b/ops").await;
        f.grant_admin_role(&admin).await;
        f.assert_all(&admin, [false, false, false, false]).await;

        // A revoked outside role is not held.
        let revoked = f.user("revoked-outside", false).await;
        f.grant(&revoked, "team-a/kept").await;
        let gone = f.grant(&revoked, "team-b/gone").await;
        f.revoke(&revoked, &gone).await;
        f.assert_all(&revoked, [false, true, true, true]).await;
    }

    #[tokio::test]
    async fn a_user_with_no_live_role_takes_a_role_and_loses_none_unless_the_caller_created_it() {
        let f = Fixture::new().await;
        let fresh = f.user("fresh", false).await;
        f.assert_all(&fresh, [false, false, true, false]).await;

        let emptied = f.user("emptied", false).await;
        let role = f.grant(&emptied, "team-a/ops").await;
        f.revoke(&emptied, &role).await;
        f.assert_all(&emptied, [false, false, true, false]).await;

        // The caller's own user, with every role revoked, may get a role again.
        let owned = f.user("owned", true).await;
        let role = f.grant(&owned, "team-a/own").await;
        f.assert_all(&owned, [true, true, true, true]).await;
        f.revoke(&owned, &role).await;
        f.assert_all(&owned, [false, true, true, true]).await;
    }

    #[tokio::test]
    async fn a_role_can_be_added_again_to_an_owned_user_whose_roles_were_revoked() {
        let f = Fixture::new().await;
        let owned = f.user("owned", true).await;
        let old = f.grant(&owned, "team-a/old").await;
        f.revoke(&owned, &old).await;
        let new = insert_role(&f.db, "team-a/new").await;
        let admin = admin_as(&f.services, user_token_for("svc", f.svc_id)).await;
        require_may_change_user(&admin, "add role", owned.id, UserChange::RoleAdd)
            .await
            .unwrap();
        RolesApi
            .api_add_user_role(admin, Path(owned.id), Path(new.id), Json(None))
            .await
            .unwrap();
    }

    /// Two limited callers share a user: each gives and takes back its own
    /// role, and the routes refuse the other's.
    #[tokio::test]
    async fn a_limited_caller_adds_and_revokes_only_its_own_role_on_a_shared_user() {
        let f = Fixture::new().await;
        let shared = f.user("shared", false).await;
        let theirs = f.grant(&shared, "team-b/vm").await;
        let ours = insert_role(&f.db, "team-a/vm").await;
        let caller = || async { admin_as(&f.services, user_token_for("svc", f.svc_id)).await };
        let live = || async {
            let mut ids: Vec<RoleId> = UserRoleAssignment::Entity::find()
                .filter(UserRoleAssignment::Column::UserId.eq(shared.id))
                .filter(UserRoleAssignment::Column::RevokedAt.is_null())
                .all(&f.db)
                .await
                .unwrap()
                .into_iter()
                .map(|assignment| assignment.role_id)
                .collect();
            ids.sort();
            ids
        };
        let mut both = vec![ours.id, theirs.id];
        both.sort();

        f.check(&shared, UserChange::RoleAdd).await.unwrap();
        RolesApi
            .api_add_user_role(caller().await, Path(shared.id), Path(ours.id), Json(None))
            .await
            .unwrap();
        assert_eq!(live().await, both);

        // The other caller's role is out of reach in every direction.
        assert!(matches!(
            RolesApi
                .api_delete_user_role(caller().await, Path(shared.id), Path(theirs.id))
                .await,
            Err(WarpgateError::AccessRoleOutsidePrefix(_))
        ));
        assert!(matches!(
            RolesApi
                .api_add_user_role(caller().await, Path(shared.id), Path(theirs.id), Json(None))
                .await,
            Err(WarpgateError::AccessRoleOutsidePrefix(_))
        ));
        assert!(matches!(
            RolesApi
                .api_update_user_role(
                    caller().await,
                    Path(shared.id),
                    Path(theirs.id),
                    Json(UpdateUserRoleRequest { expires_at: None }),
                )
                .await,
            Err(WarpgateError::AccessRoleOutsidePrefix(_))
        ));
        assert_eq!(live().await, both);

        f.check(&shared, UserChange::RoleRemove).await.unwrap();
        RolesApi
            .api_delete_user_role(caller().await, Path(shared.id), Path(ours.id))
            .await
            .unwrap();
        assert_eq!(live().await, vec![theirs.id]);
    }

    #[tokio::test]
    async fn a_caller_that_is_not_limited_is_unchanged() {
        let f = Fixture::new().await;
        let user = f.user("stranger", false).await;
        f.grant(&user, "team-b/out").await;
        let admin = admin_as(&f.services, RequestAuthorization::AdminToken).await;
        for change in ALL {
            require_may_change_user(&admin, "test", user.id, change)
                .await
                .unwrap();
        }
    }
}

#[cfg(test)]
mod reserved_username_tests {
    use super::is_reserved_username;

    #[test]
    fn the_public_session_name_is_reserved() {
        assert!(is_reserved_username("<public>"));
        assert!(is_reserved_username("<PUBLIC>"));
        assert!(!is_reserved_username("public"));
        assert!(!is_reserved_username("alice"));
        assert!(!is_reserved_username(""));
    }
}
