use std::collections::{HashMap, HashSet};

use poem::session::Session;
use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{IntoResponse, handler};
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::prelude::Expr;
use sea_orm::sea_query::{ExprTrait, Func};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, QueryTrait,
};
use warpgate_common::auth::ApprovalKind;
use warpgate_common::helpers::username::{username_eq_ci, username_key};
use warpgate_common::{AdminPermission, Protocol, TargetId, UserId, WarpgateError};
use warpgate_common_http::{AuthenticatedRequestContext, LoginWatch};
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_core::live_streams::LiveStreamsQuery;
use warpgate_core::{
    ConfigProvider, SessionApprovalRequestSnapshot, SessionsFilter, TargetSessionSnapshot,
    UserSessionSnapshot, target_shared_publicly,
};
use warpgate_db_entities::{
    Node, PendingSessionClose, SessionApprovalRequest, Target, TargetSession, Ticket, User,
    UserRoleAssignment, UserSession,
};

use super::AdminContext;
use super::pagination::PaginatedResponse;
use crate::api::common::{
    LimitedSessionScope, LimitedSessionStanding, limited_session_scope, require_admin_permission,
    require_not_role_limited,
};

pub struct Api;

/// Sessions recorded under `username`, in any case. `lower()` alone misses
/// letters outside ASCII on SQLite, so the names in the table are compared too.
async fn sessions_of_username(
    db: &DatabaseConnection,
    username: &str,
) -> Result<Condition, WarpgateError> {
    let mut names: Vec<String> = UserSession::Entity::find()
        .select_only()
        .column(UserSession::Column::Username)
        .filter(UserSession::Column::Username.is_not_null())
        .distinct()
        .into_tuple()
        .all(db)
        .await?;
    names.retain(|name| username_eq_ci(name, username));
    Ok(Condition::any()
        .add(
            Expr::expr(Func::lower(Expr::col(UserSession::Column::Username)))
                .eq(username_key(username)),
        )
        .add(UserSession::Column::Username.is_in(names)))
}

#[derive(ApiResponse)]
enum GetSessionsResponse {
    #[oai(status = 200)]
    Ok(Json<PaginatedResponse<UserSessionSnapshot>>),
}

/// Whether open sessions of a user remain that the caller can neither close
/// nor (wholly) see. It names no session and no target.
#[derive(Object)]
struct HiddenSessions {
    remaining: bool,
}

#[derive(ApiResponse)]
enum GetHiddenSessionsResponse {
    #[oai(status = 200)]
    Ok(Json<HiddenSessions>),
}

#[derive(ApiResponse)]
enum CloseAllSessionsResponse {
    #[oai(status = 201)]
    Ok,
}

#[OpenApi]
impl Api {
    #[oai(path = "/sessions", method = "get", operation_id = "get_sessions")]
    #[allow(clippy::too_many_arguments)]
    async fn api_get_all_sessions(
        &self,
        admin: AdminContext,
        offset: Query<Option<u64>>,
        limit: Query<Option<u64>>,
        active_only: Query<Option<bool>>,
        logged_in_only: Query<Option<bool>>,
        username: Query<Option<String>>,
    ) -> poem::Result<GetSessionsResponse> {
        admin.require(AdminPermission::SessionsView)?;

        let db = &admin.services().db;

        // sort by both as a sorting tiebreaker
        let mut q = UserSession::Entity::find()
            .order_by_desc(UserSession::Column::Started)
            .order_by_desc(UserSession::Column::Id);

        if active_only.unwrap_or(false) {
            q = q.filter(UserSession::Column::Ended.is_null());
        }
        if logged_in_only.unwrap_or(false) {
            q = q.filter(UserSession::Column::Username.is_not_null());
        }
        if let Some(username_filter) = username.as_ref() {
            q = q.filter(sessions_of_username(db, username_filter).await?);
        }

        let scope = limited_session_scope(&admin).await?;
        if let Some(scope) = scope.as_ref() {
            q = q.filter(limited_caller_sessions(scope));
        }

        let offset = offset.unwrap_or(0);
        let limit = limit.unwrap_or(100);
        let total = q.clone().count(db).await.map_err(WarpgateError::from)?;
        let parents = q
            .offset(offset)
            .limit(limit)
            .all(db)
            .await
            .map_err(WarpgateError::from)?;
        let snapshots = user_session_snapshots(
            db,
            parents,
            scope.as_ref().map(|scope| &scope.own_target_ids),
        )
        .await?;

        Ok(GetSessionsResponse::Ok(Json(
            PaginatedResponse::from_parts(snapshots, offset, total),
        )))
    }

    /// Whether `username` (matched ignoring case, as the list's filter) has an
    /// open session this caller cannot close: so that a list with nothing
    /// left to close is not taken for a user with nothing left open. Always
    /// `false` for a caller that is not limited. Sessions the user opened
    /// under an earlier name count too, and since the list does not show them
    /// under this name, they count even if the caller could close them.
    ///
    /// With `target` given (each must be a target the caller created; any
    /// target for a caller that is not limited), only a session this caller
    /// cannot close that still reaches one of them counts: its target session
    /// there is not ended and still carries, or would still be allowed, a
    /// request or connection. Whatever cannot be checked counts as `true`.
    #[oai(
        path = "/hidden-sessions",
        method = "get",
        operation_id = "get_hidden_sessions"
    )]
    async fn api_get_hidden_sessions(
        &self,
        admin: AdminContext,
        username: Query<String>,
        target: Query<Option<Vec<TargetId>>>,
    ) -> poem::Result<GetHiddenSessionsResponse> {
        admin.require(AdminPermission::SessionsTerminate)?;
        let targets = target.0.unwrap_or_default();
        let scope = limited_session_scope(&admin).await?;
        let Some(scope) = scope else {
            return Ok(hidden_sessions(false));
        };
        if let Some(target_id) = targets.iter().find(|id| !scope.own_target_ids.contains(id)) {
            tracing::warn!(
                %target_id,
                "Refusing request: the target was not created by this user"
            );
            return Err(WarpgateError::TargetNotOwned.into());
        }

        let db = &admin.services().db;
        // A rename leaves the name on the sessions already open.
        let user_ids: Vec<UserId> = User::Entity::find_by_username(db, &username)
            .await
            .map_err(WarpgateError::from)?
            .into_iter()
            .map(|user| user.id)
            .collect();
        let sessions = UserSession::Entity::find()
            .filter(UserSession::Column::Ended.is_null())
            .filter(
                Condition::any()
                    .add(sessions_of_username(db, &username).await?)
                    .add(UserSession::Column::UserId.is_in(user_ids)),
            )
            .all(db)
            .await
            .map_err(WarpgateError::from)?;
        // Users whose access to one of the targets is gone while the session
        // that reached it is open.
        let mut cut_off: HashSet<UserId> = HashSet::new();
        for session in sessions {
            let rows = TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(session.id))
                .all(db)
                .await
                .map_err(WarpgateError::from)?;
            let target_ids: Vec<TargetId> = rows.iter().map(|row| row.target_id).collect();
            let listed_by_name = session
                .username
                .as_deref()
                .is_some_and(|name| username_eq_ci(name, &username));
            if listed_by_name
                && scope.standing(db, &session, &target_ids).await?
                    == LimitedSessionStanding::Closable
            {
                continue;
            }
            if targets.is_empty() {
                return Ok(hidden_sessions(true));
            }
            for row in rows
                .iter()
                .filter(|row| row.ended.is_none() && targets.contains(&row.target_id))
            {
                if still_reaches(&admin, &session, row).await? {
                    return Ok(hidden_sessions(true));
                }
                cut_off.extend(session.user_id);
            }
        }
        if cut_off.is_empty() {
            return Ok(hidden_sessions(false));
        }
        // Losing access ends the running requests a moment later, and each
        // node ends its own.
        let running = admin
            .services()
            .live_streams_running(&LiveStreamsQuery {
                user_ids: cut_off.into_iter().collect(),
                target_ids: targets,
            })
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "Could not check for running requests; counting the session as remaining");
                true
            });
        Ok(hidden_sessions(running))
    }

    #[oai(
        path = "/sessions",
        method = "delete",
        operation_id = "close_all_sessions"
    )]
    async fn api_close_all_sessions(
        &self,
        admin: AdminContext,
        session: &Session,
    ) -> poem::Result<CloseAllSessionsResponse> {
        admin.require(AdminPermission::SessionsTerminate)?;
        require_not_role_limited(&admin, "close all sessions").await?;

        admin
            .services()
            .close_sessions(SessionsFilter::All)
            .await
            .map_err(poem::error::InternalServerError)?;

        session.purge();

        Ok(CloseAllSessionsResponse::Ok)
    }
}

const fn hidden_sessions(remaining: bool) -> GetHiddenSessionsResponse {
    GetHiddenSessionsResponse::Ok(Json(HiddenSessions { remaining }))
}

/// Whether the open target session `row` of the open user session `session`
/// still reaches its target. It does when:
///
/// - it is bound to a connection: a node serves it (a dead node's are ended by
///   the reaper), or its protocol is not HTTP. Kubernetes sessions may be
///   shared by nodes, but each is for one target and is closed, not cut off,
///   when its access ends;
/// - a ticket admitted it: it is closed with the ticket;
/// - its close is recorded and still waiting to be done;
/// - its target is public, or its user is still admitted to the target by a
///   role (the rule the HTTP proxy re-checks a live request by) or by a ticket
///   that exists and has not expired (the rule a ticket session is opened by).
async fn still_reaches(
    ctx: &AuthenticatedRequestContext,
    session: &UserSession::Model,
    row: &TargetSession::Model,
) -> Result<bool, WarpgateError> {
    if row.node_id.is_some() || row.ticket_id.is_some() || session.protocol != Protocol::Http.name()
    {
        return Ok(true);
    }
    let Some(user_id) = session.user_id else {
        return Ok(true);
    };
    let db = &ctx.services().db;
    if ctx.services().user_close_pending(user_id).await
        || PendingSessionClose::Entity::find_by_id(session.id)
            .one(db)
            .await?
            .is_some()
    {
        return Ok(true);
    }
    if let Some(target) = Target::Entity::find_by_id(row.target_id).one(db).await?
        && warpgate_common::Target::try_from(target)
            .is_ok_and(|target| target_shared_publicly(&target))
    {
        return Ok(true);
    }
    let by_role = match ctx
        .services()
        .config_provider
        .authorize_target_by_id(user_id, row.target_id)
        .await
    {
        Ok(authorized) => authorized,
        // Failing open here only answers "remaining": the caller is told to
        // look again, nothing is admitted.
        Err(error) => {
            tracing::warn!(%error, %user_id, target_id = %row.target_id, "Could not check access to the target; counting the session as remaining");
            true
        }
    };
    if by_role {
        return Ok(true);
    }
    let now = time::OffsetDateTime::now_utc();
    Ok(Ticket::Entity::find()
        .filter(Ticket::Column::UserId.eq(user_id))
        .filter(Ticket::Column::TargetId.eq(row.target_id))
        .filter(
            Condition::any()
                .add(Ticket::Column::Expiry.is_null())
                .add(Ticket::Column::Expiry.gt(now)),
        )
        .count(db)
        .await?
        > 0)
}

/// The user sessions a limited caller may see: those with at least one target
/// session on a target it created (other targets of the same session are
/// listed without their details, see [`user_session_snapshots`]), and those
/// with no target session whose user holds an access role inside its prefix.
/// The nil id is no account and matches nothing.
pub(super) fn limited_caller_sessions(scope: &LimitedSessionScope) -> Condition {
    if scope.user_id.0.is_nil() {
        return Condition::all().add(Expr::val(1).eq(0));
    }
    let own_targets = Target::Entity::find()
        .select_only()
        .column(Target::Column::Id)
        .filter(Target::Column::CreatorUserId.eq(scope.user_id))
        .into_query();
    let on_own = TargetSession::Entity::find()
        .select_only()
        .column(TargetSession::Column::UserSessionId)
        .filter(TargetSession::Column::TargetId.in_subquery(own_targets))
        .into_query();
    let mut visible = Condition::any().add(UserSession::Column::Id.in_subquery(on_own));
    if !scope.prefix_role_ids.is_empty() {
        let with_targets = TargetSession::Entity::find()
            .select_only()
            .column(TargetSession::Column::UserSessionId)
            .filter(TargetSession::Column::UserSessionId.is_not_null())
            .into_query();
        let bound_users = UserRoleAssignment::Entity::find()
            .select_only()
            .column(UserRoleAssignment::Column::UserId)
            .filter(UserRoleAssignment::Column::RoleId.is_in(scope.prefix_role_ids.clone()))
            .filter(UserRoleAssignment::Column::RevokedAt.is_null())
            .into_query();
        visible = visible.add(
            Condition::all()
                .add(UserSession::Column::Id.not_in_subquery(with_targets))
                .add(UserSession::Column::UserId.in_subquery(bound_users)),
        );
    }
    visible
}

/// The snapshots of `parents` with their target sessions and admin approvals.
/// With `visible_targets` (a limited caller's own targets), target sessions
/// and approvals on any other target are left out, so neither the id nor the
/// name of another account's target is shown.
pub(super) async fn user_session_snapshots(
    db: &DatabaseConnection,
    parents: Vec<UserSession::Model>,
    visible_targets: Option<&HashSet<TargetId>>,
) -> Result<Vec<UserSessionSnapshot>, WarpgateError> {
    let visible = |target_id: Option<TargetId>| {
        visible_targets.is_none_or(|ids| target_id.is_some_and(|id| ids.contains(&id)))
    };
    let parent_ids = parents.iter().map(|session| session.id).collect::<Vec<_>>();

    let approvals = if parent_ids.is_empty() {
        vec![]
    } else {
        SessionApprovalRequest::Entity::find()
            .filter(SessionApprovalRequest::Column::SessionId.is_in(parent_ids.clone()))
            .filter(SessionApprovalRequest::Column::Kind.eq(ApprovalKind::Admin))
            .all(db)
            .await?
    };

    let approval_target_names = approvals
        .iter()
        .map(|a| a.target.clone())
        .collect::<Vec<_>>();
    let approval_targets = if approval_target_names.is_empty() {
        HashMap::new()
    } else {
        Target::Entity::find()
            .filter(Target::Column::Name.is_in(approval_target_names))
            .all(db)
            .await?
            .into_iter()
            .map(|t| (t.name.clone(), t))
            .collect::<HashMap<_, _>>()
    };

    let targets = if parent_ids.is_empty() {
        vec![]
    } else {
        TargetSession::Entity::find()
            .filter(TargetSession::Column::UserSessionId.is_in(parent_ids.clone()))
            .order_by_desc(TargetSession::Column::Started)
            .all(db)
            .await?
            .into_iter()
            .filter(|target| visible(Some(target.target_id)))
            .collect()
    };

    let mut node_ids = parents
        .iter()
        .filter_map(|session| session.node_id)
        .chain(targets.iter().filter_map(|session| session.node_id))
        .collect::<Vec<_>>();
    node_ids.sort_unstable();
    node_ids.dedup();
    let node_names = if node_ids.is_empty() {
        HashMap::new()
    } else {
        Node::Entity::find()
            .filter(Node::Column::Id.is_in(node_ids))
            .all(db)
            .await?
            .into_iter()
            .map(|node| (node.id, node.hostname))
            .collect::<HashMap<_, _>>()
    };

    let mut approvals_by_session: HashMap<_, Vec<_>> = HashMap::new();
    for approval in approvals {
        let parent_id = approval.session_id;
        let target = approval.target.clone();
        let mut snapshot: SessionApprovalRequestSnapshot = approval.into();
        if let Some(target) = approval_targets.get(&target) {
            snapshot.target_id = Some(target.id);
        }
        if !visible(snapshot.target_id) {
            continue;
        }
        approvals_by_session
            .entry(parent_id)
            .or_default()
            .push(snapshot);
    }

    let mut targets_by_parent: HashMap<_, Vec<_>> = HashMap::new();
    for target in targets {
        let parent_id = target.user_session_id;
        let mut snapshot: TargetSessionSnapshot = target.into();
        snapshot.node_hostname = snapshot.node_id.and_then(|id| node_names.get(&id).cloned());
        targets_by_parent
            .entry(parent_id)
            .or_default()
            .push(snapshot);
    }

    Ok(parents
        .into_iter()
        .map(|parent| {
            let mut snapshot: UserSessionSnapshot = parent.into();
            snapshot.node_hostname = snapshot.node_id.and_then(|id| node_names.get(&id).cloned());
            snapshot.target_sessions = targets_by_parent.remove(&snapshot.id).unwrap_or_default();
            snapshot.admin_approvals = approvals_by_session
                .remove(&snapshot.id)
                .unwrap_or_default();
            snapshot
        })
        .collect())
}

#[handler]
pub async fn api_get_sessions_changes_stream(
    ctx: Data<&AuthenticatedRequestContext>,
    req: &poem::Request,
    ws: WebSocket,
) -> poem::Result<impl IntoResponse> {
    require_admin_permission(&ctx, Some(AdminPermission::SessionsView)).await?;
    let mut login = LoginWatch::start(req, &ctx).await?.passive();
    Ok(refresh_notification_stream(
        ws,
        ctx.services().cluster.subscribe(),
        move || async move { login.ended().await },
        |msg| matches!(msg, ClusterNotification::SessionsChanged).then(String::new),
    ))
}

#[cfg(test)]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    /// The filter finds a name in any case, letters outside ASCII included,
    /// and no other name.
    #[tokio::test]
    async fn sessions_are_found_by_username_in_any_case() {
        let db = crate::api::test_support::setup_db().await;
        for name in [Some("Émile"), Some("émile"), Some("emile"), None] {
            UserSession::ActiveModel {
                id: Set(warpgate_common::UserSessionId(Uuid::new_v4())),
                username: Set(name.map(str::to_owned)),
                user_id: Set(None),
                remote_address: Set("127.0.0.1:22".into()),
                started: Set(OffsetDateTime::now_utc()),
                ended: Set(None),
                protocol: Set("SSH".into()),
                node_id: Set(None),
                auth_state_node_id: Set(None),
                opened_from: Set(None),
                closed: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        for (filter, found) in [("Émile", 2), ("ÉMILE", 2), ("Emile", 1), ("bob", 0)] {
            let condition = sessions_of_username(&db, filter).await.unwrap();
            let sessions = UserSession::Entity::find().filter(condition);
            assert_eq!(sessions.count(&db).await.unwrap(), found, "{filter}");
        }
    }

    #[tokio::test]
    async fn user_session_snapshot_contains_its_target_sessions() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let parent_id = warpgate_common::UserSessionId(Uuid::new_v4());
        let node_id = warpgate_common::NodeId(Uuid::new_v4());
        let parent = UserSession::ActiveModel {
            id: Set(parent_id),
            username: Set(Some("alice".into())),
            user_id: Set(Some(UserId(Uuid::new_v4()))),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("SSH".into()),
            node_id: Set(Some(node_id)),
            auth_state_node_id: Set(None),
            opened_from: Set(None),
            closed: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        for _ in 0..2 {
            TargetSession::ActiveModel {
                id: Set(warpgate_common::TargetSessionId(Uuid::new_v4())),
                user_session_id: Set(parent_id),
                target_snapshot: Set(r#"{"name":"web"}"#.into()),
                target_id: Set(TargetId(Uuid::new_v4())),
                started: Set(parent.started),
                ended: Set(None),
                ticket_id: Set(None),
                node_id: Set(Some(node_id)),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        let snapshot = user_session_snapshots(&db, vec![parent], None)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(snapshot.target_sessions.len(), 2);
    }
}

#[cfg(test)]
mod own_target_tests {
    use poem_openapi::types::ToJSON;
    use uuid::Uuid;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_session_of, insert_session_on, insert_ssh_target, insert_user_with_role,
        services, setup_db, user_token_for,
    };

    async fn listed_items(admin: AdminContext) -> (u64, Vec<serde_json::Value>) {
        let GetSessionsResponse::Ok(body) = Api
            .api_get_all_sessions(
                admin,
                Query(None),
                Query(None),
                Query(None),
                Query(None),
                Query(None),
            )
            .await
            .unwrap();
        let json = body.0.to_json().unwrap();
        (
            json["total"].as_u64().unwrap(),
            json["items"].as_array().unwrap().clone(),
        )
    }

    async fn listed(admin: AdminContext) -> (u64, Vec<String>) {
        let (total, items) = listed_items(admin).await;
        let ids = items
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
        (total, ids)
    }

    #[tokio::test]
    async fn a_limited_caller_lists_only_sessions_on_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let on_own = insert_session_on(&db, &[own.id]).await;
        let _on_other = insert_session_on(&db, &[other.id]).await;
        let mixed = insert_session_on(&db, &[own.id, other.id]).await;
        let _on_none = insert_session_on(&db, &[]).await;
        // A session touching an own target is listed, also when it touches
        // another account's target too; one on none of them, or on no target
        // with a user outside the prefix, is not.
        let admin = admin_as(&services, user_token_for("svc", svc_id)).await;
        let (total, items) = listed_items(admin).await;
        assert_eq!(total, 2);
        let mut ids: Vec<&str> = items
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        ids.sort_unstable();
        let mut want = vec![on_own.0.to_string(), mixed.0.to_string()];
        want.sort_unstable();
        assert_eq!(ids, want);
        // Neither the id nor the name of the other account's target shows.
        for item in &items {
            let targets = item["target_sessions"].as_array().unwrap();
            assert_eq!(targets.len(), 1, "{item}");
            assert_eq!(targets[0]["target_id"], own.id.to_string(), "{item}");
            let text = item.to_string();
            assert!(!text.contains(&other.id.to_string()), "{text}");
        }

        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        let (total, items) = listed_items(admin).await;
        assert_eq!(total, 4);
        let full_mixed = items
            .iter()
            .find(|item| item["id"] == mixed.0.to_string())
            .unwrap();
        assert_eq!(full_mixed["target_sessions"].as_array().unwrap().len(), 2);
        let nil = admin_as(&services, user_token_for("svc", UserId(Uuid::nil()))).await;
        assert_eq!(listed(nil).await.0, 0);
    }

    #[tokio::test]
    async fn a_limited_caller_lists_target_less_sessions_of_its_bound_users_only() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let bound = insert_user_with_role(&db, "team-a/dev").await;
        let foreign = insert_user_with_role(&db, "team-b/dev").await;
        let revoked = insert_user_with_role(&db, "team-a/old").await;
        UserRoleAssignment::Entity::update_many()
            .col_expr(
                UserRoleAssignment::Column::RevokedAt,
                Expr::value(time::OffsetDateTime::now_utc()),
            )
            .filter(UserRoleAssignment::Column::UserId.eq(revoked.id))
            .exec(&db)
            .await
            .unwrap();
        let of_bound = insert_session_of(&db, bound.id, &[]).await;
        let _of_foreign = insert_session_of(&db, foreign.id, &[]).await;
        let _of_revoked = insert_session_of(&db, revoked.id, &[]).await;
        let _of_nobody = insert_session_on(&db, &[]).await;

        let admin = admin_as(&services, user_token_for("svc", svc_id)).await;
        assert_eq!(listed(admin).await, (1, vec![of_bound.0.to_string()]));
        let nil = admin_as(&services, user_token_for("svc", UserId(Uuid::nil()))).await;
        assert_eq!(listed(nil).await.0, 0);
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert_eq!(listed(admin).await.0, 4);
    }

    #[tokio::test]
    async fn close_all_sessions_is_refused_to_a_limited_caller_only() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let admin = admin_as(&services, user_token_for("svc", UserId(Uuid::new_v4()))).await;
        assert!(
            Api.api_close_all_sessions(admin, &Session::default())
                .await
                .is_err()
        );
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            Api.api_close_all_sessions(admin, &Session::default())
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod hidden_sessions_tests {
    use poem::EndpointExt;
    use poem::test::TestClient;
    use poem_openapi::OpenApiService;
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, DatabaseConnection};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{NodeId, RoleId, TargetId, UserId, UserSessionId};
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_core::live_streams::LiveStreamKind;
    use warpgate_db_entities::Ticket::TicketOrigin;
    use warpgate_db_entities::{AdminRole, TargetRoleAssignment, UserAdminRoleAssignment};

    use super::*;
    use crate::api::test_support::{
        admin_as, context, insert_role, insert_session_named, insert_session_of, insert_ssh_target,
        insert_user, insert_user_with_role, services, setup_db, user_token_for,
    };

    async fn hidden(
        admin: AdminContext,
        username: &str,
        targets: &[TargetId],
    ) -> poem::Result<bool> {
        let targets = (!targets.is_empty()).then(|| targets.to_vec());
        let GetHiddenSessionsResponse::Ok(body) = Api
            .api_get_hidden_sessions(admin, Query(username.to_owned()), Query(targets))
            .await?;
        Ok(body.0.remaining)
    }

    /// A target session of `session` on `target`, open, carrying a live
    /// connection when `node` is set, admitted by `ticket` if given.
    async fn add_target_session(
        db: &DatabaseConnection,
        session: UserSessionId,
        target: TargetId,
        node: Option<NodeId>,
        ticket: Option<Uuid>,
    ) {
        TargetSession::ActiveModel {
            id: Set(warpgate_common::TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(session),
            target_snapshot: Set(r#"{"name":"t"}"#.into()),
            target_id: Set(target),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            ticket_id: Set(ticket),
            node_id: Set(node),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// Grants `user` access to `target` through a new role; returns the role.
    async fn grant_target(
        db: &DatabaseConnection,
        user: UserId,
        target: TargetId,
        name: &str,
    ) -> RoleId {
        let role = insert_role(db, name).await;
        UserRoleAssignment::Entity::idempotent_grant(db, user, role.id, None)
            .await
            .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target),
            role_id: Set(role.id),
        }
        .insert(db)
        .await
        .unwrap();
        role.id
    }

    async fn revoke_role(db: &DatabaseConnection, user: UserId, role: RoleId) {
        UserRoleAssignment::Entity::update_many()
            .col_expr(
                UserRoleAssignment::Column::RevokedAt,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(UserRoleAssignment::Column::UserId.eq(user))
            .filter(UserRoleAssignment::Column::RoleId.eq(role))
            .exec(db)
            .await
            .unwrap();
    }

    async fn insert_ticket(
        db: &DatabaseConnection,
        user: UserId,
        target: TargetId,
        uses_left: Option<i16>,
        expiry: Option<OffsetDateTime>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        warpgate_db_entities::Ticket::ActiveModel {
            id: Set(id),
            secret_hash: Set("hash".into()),
            user_id: Set(user),
            description: Set(String::new()),
            target_id: Set(target),
            uses_left: Set(uses_left),
            origin: Set(TicketOrigin::AdminIssued),
            expiry: Set(expiry),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn hidden_sessions_says_whether_a_user_has_sessions_the_caller_cannot_close() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;

        // A target-less session of a user bound to no role of the prefix.
        insert_session_named(&db, "unbound", UserId(Uuid::new_v4()), &[]).await;
        // A session on both instances' targets, of "Bob".
        insert_session_named(&db, "Bob", UserId(Uuid::new_v4()), &[own.id, other.id]).await;
        // A session the caller lists and may close.
        insert_session_named(&db, "listed", UserId(Uuid::new_v4()), &[own.id]).await;
        // A target-less session of a user bound to the prefix: closable too.
        let bound = insert_user_with_role(&db, "team-a/dev").await;
        insert_session_named(&db, "bound", bound.id, &[]).await;

        assert!(hidden(svc().await, "unbound", &[]).await.unwrap());
        assert!(hidden(svc().await, "Bob", &[]).await.unwrap());
        assert!(!hidden(svc().await, "listed", &[]).await.unwrap());
        assert!(!hidden(svc().await, "bound", &[]).await.unwrap());

        // Not limited: always no.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(!hidden(admin, "unbound", &[]).await.unwrap());
    }

    /// Cove takes a list with nothing left to close for a user with nothing
    /// left open unless `hidden-sessions` says otherwise. So the list may only
    /// leave out a session, or some of its targets, that the question admits.
    #[tokio::test]
    async fn every_session_the_list_leaves_out_or_shortens_is_admitted_by_the_question() {
        use poem_openapi::types::ToJSON;

        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let bound = insert_user_with_role(&db, "team-a/dev").await;
        let foreign = insert_user_with_role(&db, "team-b/dev").await;

        let mut sessions = vec![];
        for (who, user_id) in [("bound", bound.id), ("foreign", foreign.id)] {
            for (on, targets) in [
                ("none", vec![]),
                ("own", vec![own.id]),
                ("other", vec![other.id]),
                ("both", vec![own.id, other.id]),
            ] {
                let name = format!("{who}-on-{on}");
                let id = insert_session_named(&db, &name, user_id, &targets).await;
                sessions.push((name, id, targets.len()));
            }
        }

        let GetSessionsResponse::Ok(body) = Api
            .api_get_all_sessions(
                svc().await,
                Query(None),
                Query(None),
                Query(None),
                Query(None),
                Query(None),
            )
            .await
            .unwrap();
        let list = body.0.to_json().unwrap();
        let shown_whole = |id: UserSessionId, targets: usize| {
            list["items"].as_array().unwrap().iter().any(|item| {
                item["id"] == id.0.to_string()
                    && item["target_sessions"].as_array().unwrap().len() == targets
            })
        };

        let mut left_out = 0;
        for (name, id, targets) in &sessions {
            if !shown_whole(*id, *targets) {
                left_out += 1;
                assert!(hidden(svc().await, name, &[]).await.unwrap(), "{name}");
            }
        }
        // Guards the test itself: this caller does not see everything.
        assert_eq!(left_out, 5);
    }

    #[tokio::test]
    async fn hidden_sessions_answers_no_for_an_unknown_username() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        insert_session_named(&db, "unbound", UserId(Uuid::new_v4()), &[]).await;
        let admin = admin_as(&services, user_token_for("svc", UserId(Uuid::new_v4()))).await;
        assert!(!hidden(admin, "nobody-of-that-name", &[]).await.unwrap());
    }

    #[tokio::test]
    async fn hidden_sessions_matches_the_username_ignoring_case() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        insert_session_named(&db, "Bob", UserId(Uuid::new_v4()), &[]).await;
        let admin = admin_as(&services, user_token_for("svc", UserId(Uuid::new_v4()))).await;
        assert!(hidden(admin, "bob", &[]).await.unwrap());
    }

    #[tokio::test]
    async fn hidden_sessions_with_targets_counts_only_shared_sessions_still_reaching_them() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let quiet = insert_ssh_target(&db, "quiet", "h3", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let bob = insert_user(&db, "bob").await;
        grant_target(&db, bob.id, own.id, "team-a/own").await;
        grant_target(&db, bob.id, quiet.id, "team-a/quiet").await;

        // On both instances: the HTTP record on the own target still admits.
        let shared = insert_session_named(&db, "bob", bob.id, &[other.id]).await;
        add_target_session(&db, shared, own.id, None, None).await;
        // Only on the caller's own target: closable, so it does not count.
        insert_session_named(&db, "bob", bob.id, &[quiet.id]).await;
        // Target-less sessions do not count when targets are given.
        insert_session_named(&db, "bob", bob.id, &[]).await;

        assert!(hidden(svc().await, "bob", &[own.id]).await.unwrap());
        assert!(!hidden(svc().await, "bob", &[quiet.id]).await.unwrap());

        // A target of another instance, or none at all, is refused alike.
        for target in [other.id, TargetId(Uuid::new_v4())] {
            let err = hidden(svc().await, "bob", &[target]).await.unwrap_err();
            assert_eq!(err.status(), poem::http::StatusCode::FORBIDDEN);
            let err = hidden(svc().await, "bob", &[own.id, target])
                .await
                .unwrap_err();
            assert_eq!(err.status(), poem::http::StatusCode::FORBIDDEN);
        }
        // Not limited: any target, and always no.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(!hidden(admin, "bob", &[other.id]).await.unwrap());
    }

    #[tokio::test]
    async fn an_http_record_counts_only_while_its_user_is_admitted() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let bob = insert_user(&db, "bob").await;
        let role = grant_target(&db, bob.id, own.id, "team-a/own").await;
        let shared = insert_session_named(&db, "bob", bob.id, &[other.id]).await;
        add_target_session(&db, shared, own.id, None, None).await;
        assert!(hidden(svc().await, "bob", &[own.id]).await.unwrap());

        // The role is removed: every request is refused while the row stays
        // open, so it no longer counts.
        revoke_role(&db, bob.id, role).await;
        assert!(!hidden(svc().await, "bob", &[own.id]).await.unwrap());

        // An expired ticket does not admit; one still valid does.
        let past = OffsetDateTime::now_utc() - time::Duration::hours(1);
        insert_ticket(&db, bob.id, own.id, None, Some(past)).await;
        assert!(!hidden(svc().await, "bob", &[own.id]).await.unwrap());
        let future = OffsetDateTime::now_utc() + time::Duration::hours(1);
        insert_ticket(&db, bob.id, own.id, Some(1), Some(future)).await;
        assert!(hidden(svc().await, "bob", &[own.id]).await.unwrap());
    }

    #[tokio::test]
    async fn an_open_connection_counts_after_its_single_use_ticket_is_spent() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(UserId(Uuid::new_v4()))).await;
        let bob = insert_user(&db, "bob").await;
        // Spent (no uses left) and expired: it admits nothing new.
        let past = OffsetDateTime::now_utc() - time::Duration::hours(1);
        let ticket = insert_ticket(&db, bob.id, own.id, Some(0), Some(past)).await;
        let shared = insert_session_named(&db, "bob", bob.id, &[other.id]).await;
        // The SSH connection it opened is still served by a node.
        let node = NodeId(Uuid::new_v4());
        add_target_session(&db, shared, own.id, Some(node), Some(ticket)).await;
        let admin = admin_as(&services, user_token_for("svc", svc_id)).await;
        assert!(hidden(admin, "bob", &[own.id]).await.unwrap());
    }

    /// One sign-in with an open WebSocket on each of two of the caller's
    /// targets, A and B, and on another instance's target, so the caller
    /// cannot close it. The role on A is removed: A's connection is ended and
    /// new ones refused, but A's row stays open.
    #[tokio::test]
    async fn after_a_role_removal_only_the_still_admitted_target_counts() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let a = insert_ssh_target(&db, "a", "h1", None, Some(svc_id)).await;
        let b = insert_ssh_target(&db, "b", "h2", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h3", None, Some(UserId(Uuid::new_v4()))).await;
        let bob = insert_user(&db, "bob").await;
        let role_a = grant_target(&db, bob.id, a.id, "team-a/a").await;
        grant_target(&db, bob.id, b.id, "team-a/b").await;
        let sign_in = insert_session_named(&db, "bob", bob.id, &[other.id]).await;
        add_target_session(&db, sign_in, a.id, None, None).await;
        add_target_session(&db, sign_in, b.id, None, None).await;
        revoke_role(&db, bob.id, role_a).await;

        assert!(!hidden(svc().await, "bob", &[a.id]).await.unwrap());
        assert!(hidden(svc().await, "bob", &[b.id]).await.unwrap());
    }

    /// A user with a session on the caller's target `own` and on another
    /// instance's, which no role or ticket admits to `own` any more.
    struct CutOff {
        services: warpgate_core::Services,
        svc_id: UserId,
        own: TargetId,
        user: UserId,
        session: UserSessionId,
    }

    impl CutOff {
        async fn new() -> Self {
            let db = setup_db().await;
            let services = services(&db, &[("svc", "team-a/")]).await;
            let svc_id = UserId(Uuid::new_v4());
            let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
            let other = insert_ssh_target(&db, "other", "h2", None, None).await;
            let bob = insert_user(&db, "bob").await;
            let session = insert_session_named(&db, "bob", bob.id, &[own.id, other.id]).await;
            Self {
                services,
                svc_id,
                own: own.id,
                user: bob.id,
                session,
            }
        }

        async fn hidden(&self, username: &str, targets: &[TargetId]) -> bool {
            let svc = admin_as(&self.services, user_token_for("svc", self.svc_id)).await;
            hidden(svc, username, targets).await.unwrap()
        }
    }

    async fn end_session(db: &DatabaseConnection, id: UserSessionId) {
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::Ended,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(UserSession::Column::Id.eq(id))
            .exec(db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_running_request_counts_until_it_ends() {
        let f = CutOff::new().await;
        assert!(!f.hidden("bob", &[f.own]).await);
        let (_close, close_rx) = tokio::sync::broadcast::channel(1);
        let mut running =
            f.services
                .live_streams
                .watch(close_rx, f.user, f.own, LiveStreamKind::RoleBased, None);
        assert!(f.hidden("bob", &[f.own]).await);
        // The re-check ends it.
        f.services
            .live_streams
            .cancel(f.user, f.own, LiveStreamKind::RoleBased);
        running.recv().await.unwrap();
        drop(running);
        for _ in 0..100 {
            if !f.hidden("bob", &[f.own]).await {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the ended request still counts");
    }

    #[tokio::test]
    async fn a_node_that_does_not_answer_counts_as_running_a_request() {
        let f = CutOff::new().await;
        assert!(!f.hidden("bob", &[f.own]).await);
        warpgate_db_entities::Node::ActiveModel {
            id: Set(NodeId(Uuid::new_v4())),
            address: Set("127.0.0.1:1".into()),
            hostname: Set("gone".into()),
            last_seen: Set(OffsetDateTime::now_utc() - time::Duration::seconds(40)),
            tls_spki_sha256: Set(None),
            encryption_key_fingerprint: Set(None),
        }
        .insert(&f.services.db)
        .await
        .unwrap();
        assert!(f.hidden("bob", &[f.own]).await);
    }

    #[tokio::test]
    async fn a_session_that_is_not_http_counts_while_it_is_open() {
        let f = CutOff::new().await;
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::Protocol,
                Expr::value(Protocol::Kubernetes.name()),
            )
            .filter(UserSession::Column::Id.eq(f.session))
            .exec(&f.services.db)
            .await
            .unwrap();
        assert!(f.hidden("bob", &[f.own]).await);
    }

    #[tokio::test]
    async fn a_session_waiting_to_be_closed_counts() {
        let f = CutOff::new().await;
        PendingSessionClose::ActiveModel {
            user_session_id: Set(f.session),
            queued: Set(OffsetDateTime::now_utc()),
        }
        .insert(&f.services.db)
        .await
        .unwrap();
        assert!(f.hidden("bob", &[f.own]).await);
    }

    #[tokio::test]
    async fn a_public_target_is_reached_without_a_role() {
        let f = CutOff::new().await;
        Target::ActiveModel {
            id: Set(f.own),
            kind: Set(Target::TargetKind::Http),
            options: Set(serde_json::json!({"http": {"url": "http://h1", "public": true}})),
            ..Default::default()
        }
        .update(&f.services.db)
        .await
        .unwrap();
        assert!(f.hidden("bob", &[f.own]).await);
    }

    #[tokio::test]
    async fn a_session_opened_before_a_rename_counts_under_both_names() {
        let f = CutOff::new().await;
        // One the caller could close, but does not find by the new name.
        let alone = insert_session_named(&f.services.db, "bob", f.user, &[f.own]).await;
        end_session(&f.services.db, f.session).await;
        User::ActiveModel {
            id: Set(f.user),
            username: Set("robert".into()),
            ..Default::default()
        }
        .update(&f.services.db)
        .await
        .unwrap();
        assert!(f.hidden("Robert", &[]).await);
        // By the old name the list shows it.
        assert!(!f.hidden("bob", &[]).await);
        end_session(&f.services.db, alone).await;
        assert!(!f.hidden("robert", &[]).await);
    }

    /// A limited account with the permission to close sessions, signed in.
    async fn limited_web_user(db: &DatabaseConnection) -> RequestAuthorization {
        let svc = insert_user(db, "svc").await;
        let role_id = Uuid::new_v4();
        AdminRole::ActiveModel {
            id: Set(role_id),
            name: Set("sessions".into()),
            description: Set(String::new()),
            builtin: Set(false),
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
            sessions_view: Set(true),
            sessions_terminate: Set(true),
            approve_sessions: Set(false),
            recordings_view: Set(false),
            tickets_create: Set(false),
            tickets_delete: Set(false),
            config_edit: Set(false),
            admin_roles_manage: Set(false),
            ticket_requests_manage: Set(false),
            gitops_manage: Set(false),
            ssh_keys_create: Set(false),
            ssh_keys_edit: Set(false),
            ssh_keys_delete: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(svc.id),
            admin_role_id: Set(role_id),
        }
        .insert(db)
        .await
        .unwrap();
        RequestAuthorization::Session(SessionAuthorization::User {
            user_id: svc.id,
            username: "svc".into(),
        })
    }

    async fn client(
        services: &warpgate_core::Services,
        auth: RequestAuthorization,
    ) -> TestClient<impl poem::Endpoint> {
        let ctx = context(services, auth).await;
        TestClient::new(OpenApiService::new(crate::api::get(), "test", "0").data(ctx))
    }

    /// An older build answers 404 here (it has no such route); this build
    /// must always answer a limited account, so that 404 keeps meaning "this
    /// build cannot tell".
    #[tokio::test]
    async fn a_limited_caller_is_answered_by_hidden_sessions() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        insert_session_named(&db, "unbound", UserId(Uuid::new_v4()), &[]).await;
        let auth = limited_web_user(&db).await;
        for (username, remaining) in [("unbound", true), ("nobody", false)] {
            let resp = client(&services, auth.clone())
                .await
                .get("/hidden-sessions")
                .query("username", &username)
                .header("X-Warpgate-Token", "unused")
                .send()
                .await;
            resp.assert_status_is_ok();
            let body: serde_json::Value = resp.json().await.value().deserialize();
            assert_eq!(body, serde_json::json!({ "remaining": remaining }));
        }
    }

    #[tokio::test]
    async fn the_session_detail_route_is_not_shadowed_by_hidden_sessions() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let id = insert_session_of(&db, UserId(Uuid::new_v4()), &[]).await;
        let resp = client(&services, RequestAuthorization::AdminToken)
            .await
            .get(format!("/sessions/{}", id.0))
            .header("X-Warpgate-Token", "unused")
            .send()
            .await;
        resp.assert_status_is_ok();
        let body: serde_json::Value = resp.json().await.value().deserialize();
        assert_eq!(body["id"], id.0.to_string());
        let resp = client(&services, RequestAuthorization::AdminToken)
            .await
            .get("/hidden-sessions")
            .query("username", &"alice")
            .header("X-Warpgate-Token", "unused")
            .send()
            .await;
        resp.assert_status_is_ok();
    }
}
