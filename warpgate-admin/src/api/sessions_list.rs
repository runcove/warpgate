use std::collections::HashMap;

use poem::session::Session;
use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{IntoResponse, handler};
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::prelude::Expr;
use sea_orm::sea_query::Func;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, QueryTrait,
};
use warpgate_common::auth::ApprovalKind;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_core::{
    SessionApprovalRequestSnapshot, SessionsFilter, TargetSessionSnapshot, UserSessionSnapshot,
};
use warpgate_db_entities::{Node, SessionApprovalRequest, Target, TargetSession, UserSession};

use super::AdminContext;
use super::pagination::PaginatedResponse;
use crate::api::common::{
    limited_caller_user_id, require_admin_permission, require_not_role_limited,
};

pub struct Api;

#[derive(ApiResponse)]
enum GetSessionsResponse {
    #[oai(status = 200)]
    Ok(Json<PaginatedResponse<UserSessionSnapshot>>),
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
            q = q.filter(
                Expr::expr(Func::lower(Expr::col(UserSession::Column::Username)))
                    .eq(username_filter.to_lowercase()),
            );
        }

        if let Some(caller) = limited_caller_user_id(&admin).await {
            q = q.filter(own_target_sessions(caller));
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
        let snapshots = user_session_snapshots(db, parents).await?;

        Ok(GetSessionsResponse::Ok(Json(
            PaginatedResponse::from_parts(snapshots, offset, total),
        )))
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

/// The user sessions with at least one target session on a target created by
/// `creator`. The nil id is no account and matches nothing.
pub(super) fn own_target_sessions(creator: uuid::Uuid) -> Condition {
    if creator.is_nil() {
        return Condition::all().add(Expr::val(1).eq(0));
    }
    let own_targets = Target::Entity::find()
        .select_only()
        .column(Target::Column::Id)
        .filter(Target::Column::CreatorUserId.eq(creator))
        .into_query();
    let own_targets_again = Target::Entity::find()
        .select_only()
        .column(Target::Column::Id)
        .filter(Target::Column::CreatorUserId.eq(creator))
        .into_query();
    let sessions = TargetSession::Entity::find()
        .select_only()
        .column(TargetSession::Column::UserSessionId)
        .filter(TargetSession::Column::TargetId.in_subquery(own_targets))
        .into_query();
    // The same rule as closing one: a session that also touches a target the
    // caller did not create is not shown, so its other targets do not leak.
    let foreign = TargetSession::Entity::find()
        .select_only()
        .column(TargetSession::Column::UserSessionId)
        .filter(TargetSession::Column::TargetId.not_in_subquery(own_targets_again))
        .into_query();
    Condition::all()
        .add(UserSession::Column::Id.in_subquery(sessions))
        .add(UserSession::Column::Id.not_in_subquery(foreign))
}

pub(super) async fn user_session_snapshots(
    db: &DatabaseConnection,
    parents: Vec<UserSession::Model>,
) -> Result<Vec<UserSessionSnapshot>, WarpgateError> {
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
    ws: WebSocket,
) -> Result<impl IntoResponse, WarpgateError> {
    require_admin_permission(&ctx, Some(AdminPermission::SessionsView)).await?;
    Ok(refresh_notification_stream(
        ws,
        ctx.services().cluster.subscribe(),
        |msg| matches!(msg, ClusterNotification::SessionsChanged).then(String::new),
    ))
}

#[cfg(test)]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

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
            user_id: Set(Some(Uuid::new_v4())),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set("SSH".into()),
            node_id: Set(Some(node_id)),
            auth_state_node_id: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        for _ in 0..2 {
            TargetSession::ActiveModel {
                id: Set(warpgate_common::TargetSessionId(Uuid::new_v4())),
                user_session_id: Set(parent_id),
                target_snapshot: Set(r#"{"name":"web"}"#.into()),
                target_id: Set(Uuid::new_v4()),
                started: Set(parent.started),
                ended: Set(None),
                ticket_id: Set(None),
                node_id: Set(Some(node_id)),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        let snapshot = user_session_snapshots(&db, vec![parent])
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
        admin_as, insert_session_on, insert_ssh_target, services, setup_db, user_token_for,
    };

    async fn listed(admin: AdminContext) -> (u64, Vec<String>) {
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
        let ids = json["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
        (json["total"].as_u64().unwrap(), ids)
    }

    #[tokio::test]
    async fn a_limited_caller_lists_only_sessions_on_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = Uuid::new_v4();
        let own = insert_ssh_target(&db, "own", "h1", None, Some(svc_id)).await;
        let other = insert_ssh_target(&db, "other", "h2", None, Some(Uuid::new_v4())).await;
        let on_own = insert_session_on(&db, &[own.id]).await;
        let _on_other = insert_session_on(&db, &[other.id]).await;
        let _mixed = insert_session_on(&db, &[own.id, other.id]).await;
        let _on_none = insert_session_on(&db, &[]).await;
        // A page smaller than the matches still counts the whole filtered set.
        let admin = admin_as(&services, user_token_for("svc", svc_id)).await;
        let (total, ids) = listed(admin).await;
        assert_eq!(total, 1);
        assert_eq!(ids, vec![on_own.0.to_string()]);

        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert_eq!(listed(admin).await.0, 4);
        let nil = admin_as(&services, user_token_for("svc", Uuid::nil())).await;
        assert_eq!(listed(nil).await.0, 0);
    }

    #[tokio::test]
    async fn close_all_sessions_is_refused_to_a_limited_caller_only() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let admin = admin_as(&services, user_token_for("svc", Uuid::new_v4())).await;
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
