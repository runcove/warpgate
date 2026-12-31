use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{IntoResponse, handler};
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use time::OffsetDateTime;
use warpgate_common::auth::ApprovalKind;
use warpgate_common::{AdminPermission, UserSessionId, WarpgateError};
use warpgate_common_http::{AuthenticatedRequestContext, LoginWatch};
use warpgate_core::approvals::{ApprovalDecision, ApprovalScope};
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_db_entities::{Parameters, SessionApprovalRequest};

use super::AdminContext;
use crate::api::common::{
    limited_caller_target_names, require_admin_permission, require_not_role_limited,
    require_target_name_owned,
};
use crate::approvals::{Approver, find_pending_approval, resolve_pending_approval};

pub struct Api;

#[derive(Object)]
struct SessionApprovalItem {
    id: String,
    protocol: String,
    address: Option<String>,
    username: String,
    target: String,
    started: OffsetDateTime,
    caching_grace_seconds: Option<i64>,
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SessionApprovalItem>>),
}

#[derive(ApiResponse)]
enum ActionResponse {
    #[oai(status = 200)]
    Ok,
    #[oai(status = 404)]
    NotFound,
}

#[derive(Object)]
struct ApproveSessionRequest {
    scope: ApprovalScope,
    target: String,
}

#[derive(Object)]
struct RejectSessionRequest {
    target: String,
}

async fn resolve_inner(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
    target: &str, // target seen by the approval to ensure no TOCTOU
    decision: ApprovalDecision,
) -> poem::Result<ActionResponse> {
    require_target_name_owned(ctx, "resolve session approval", target).await?;
    let Some(pending) = find_pending_approval(ctx, session_id, ApprovalKind::Admin, target).await?
    else {
        return Ok(ActionResponse::NotFound);
    };

    if resolve_pending_approval(ctx, Approver::Administrator, pending, decision, None).await? {
        Ok(ActionResponse::Ok)
    } else {
        Ok(ActionResponse::NotFound)
    }
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/session-approvals",
        method = "get",
        operation_id = "get_session_approvals"
    )]
    async fn api_list(&self, admin: AdminContext) -> poem::Result<ListResponse> {
        use SessionApprovalRequest as SAR;

        admin.require(AdminPermission::ApproveSessions)?;

        let own = limited_caller_target_names(&admin).await?;
        let requests = SAR::Entity::find()
            .filter(SAR::Column::Kind.eq(ApprovalKind::Admin))
            .filter(SAR::Column::Status.eq(SAR::ApprovalRequestStatus::Pending))
            .order_by_asc(SAR::Column::Started)
            .all(&admin.services().db)
            .await
            .map_err(WarpgateError::from)?;

        let caching_grace_seconds = Parameters::Entity::get(&admin.services().db)
            .await
            .map_err(WarpgateError::from)?
            .admin_approval_grace_period_seconds;

        Ok(ListResponse::Ok(Json(
            requests
                .into_iter()
                .filter(|r| own.as_ref().is_none_or(|own| own.contains(&r.target)))
                .map(|r| SessionApprovalItem {
                    id: r.session_id.to_string(),
                    protocol: r.protocol,
                    address: r.remote_address,
                    username: r.username,
                    target: r.target,
                    started: r.started,
                    caching_grace_seconds,
                })
                .collect(),
        )))
    }

    #[oai(
        path = "/session-approvals/:id/approve",
        method = "post",
        operation_id = "approve_session"
    )]
    async fn api_approve(
        &self,
        admin: AdminContext,
        Path(id): Path<UserSessionId>,
        body: Json<ApproveSessionRequest>,
    ) -> poem::Result<ActionResponse> {
        admin.require(AdminPermission::ApproveSessions)?;
        if matches!(body.scope, ApprovalScope::AllTargets) {
            // Only one target is the caller's to approve; a wider grant would
            // reach targets it did not create.
            require_not_role_limited(&admin, "approve a session for all targets").await?;
        }
        resolve_inner(
            &admin,
            id,
            &body.target,
            ApprovalDecision::Approved(body.scope),
        )
        .await
    }

    #[oai(
        path = "/session-approvals/:id/reject",
        method = "post",
        operation_id = "reject_session"
    )]
    async fn api_reject(
        &self,
        admin: AdminContext,
        Path(id): Path<UserSessionId>,
        body: Json<RejectSessionRequest>,
    ) -> poem::Result<ActionResponse> {
        admin.require(AdminPermission::ApproveSessions)?;
        resolve_inner(&admin, id, &body.target, ApprovalDecision::Rejected).await
    }
}

#[handler]
pub async fn api_get_session_approvals_stream(
    ctx: Data<&AuthenticatedRequestContext>,
    req: &poem::Request,
    ws: WebSocket,
) -> poem::Result<impl IntoResponse> {
    require_admin_permission(&ctx, Some(AdminPermission::ApproveSessions)).await?;
    let mut login = LoginWatch::start(req, &ctx).await?.passive();
    Ok(refresh_notification_stream(
        ws,
        ctx.services().cluster.subscribe(),
        move || async move { login.ended().await },
        |msg| matches!(msg, ClusterNotification::SessionApprovalsChanged).then(String::new),
    ))
}

#[cfg(test)]
mod target_owner_tests {
    use sea_orm::ActiveModelTrait;
    use sea_orm::ActiveValue::Set;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, insert_target, services, setup_db, user_token_for};

    fn forbidden<T>(result: poem::Result<T>) -> bool {
        result
            .err()
            .is_some_and(|e| e.status() == poem::http::StatusCode::FORBIDDEN)
    }

    fn approve(scope: ApprovalScope, target: &str) -> Json<ApproveSessionRequest> {
        Json(ApproveSessionRequest {
            scope,
            target: target.into(),
        })
    }

    #[tokio::test]
    async fn a_limited_user_resolves_session_approvals_only_for_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(uuid::Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let own = insert_target(&db, "own").await;
        warpgate_db_entities::Target::ActiveModel {
            id: Set(own.id),
            creator_user_id: Set(Some(svc_id)),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        insert_target(&db, "foreign").await;
        let session = || Path(UserSessionId(uuid::Uuid::new_v4()));

        // Another's target, an empty name and a missing name are refused.
        for name in ["foreign", "", "no-such-target"] {
            let limited = admin_as(&services, svc()).await;
            assert!(forbidden(
                Api.api_reject(
                    limited,
                    session(),
                    Json(RejectSessionRequest {
                        target: name.into()
                    })
                )
                .await
            ));
            let limited = admin_as(&services, svc()).await;
            assert!(forbidden(
                Api.api_approve(limited, session(), approve(ApprovalScope::Target, name))
                    .await
            ));
        }

        // Its own target passes the guard (then finds no pending approval).
        for scope in [ApprovalScope::Once, ApprovalScope::Target] {
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_approve(limited, session(), approve(scope, "own"))
                    .await,
                Ok(ActionResponse::NotFound)
            ));
        }

        // A grant for all targets reaches past its own target: refused, even
        // when the named target is its own.
        let limited = admin_as(&services, svc()).await;
        assert!(forbidden(
            Api.api_approve(
                limited,
                session(),
                approve(ApprovalScope::AllTargets, "own")
            )
            .await
        ));

        // Callers that are not limited are unchanged.
        for auth in [
            RequestAuthorization::AdminToken,
            user_token_for("other", UserId(uuid::Uuid::new_v4())),
        ] {
            let admin = admin_as(&services, auth).await;
            assert!(matches!(
                Api.api_approve(
                    admin,
                    session(),
                    approve(ApprovalScope::AllTargets, "foreign")
                )
                .await,
                Ok(ActionResponse::NotFound)
            ));
        }
    }
}
