use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::EntityTrait;
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::ticket_requests::{approve_ticket_request, deny_ticket_request};
use warpgate_db_entities::TicketRequest;

use super::AdminContext;
use crate::api::common::require_target_owned;
use crate::api::ticket_request_details::{
    TicketRequestDetails, batch_resolve_ticket_request_names,
};

/// Holds a caller limited to the targets it created to the request's target.
async fn require_request_target_owned(
    admin: &AdminContext,
    action: &str,
    request_id: Uuid,
) -> Result<(), WarpgateError> {
    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&admin.services().db)
        .await?
    else {
        return Ok(());
    };
    require_target_owned(admin, action, request.target_id).await
}

const fn admin_user_id(ctx: &AuthenticatedRequestContext) -> Option<UserId> {
    let id = ctx.auth.user_id();
    if id.0.is_nil() { None } else { Some(id) }
}

pub struct Api;

#[derive(Object)]
struct DenyTicketRequestBody {
    reason: Option<String>,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum ApproveTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum DenyTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/ticket-requests/:id/approve",
        method = "post",
        operation_id = "approve_ticket_request"
    )]
    async fn api_approve_ticket_request(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<ApproveTicketRequestResponse, WarpgateError> {
        admin.require(AdminPermission::TicketRequestsManage)?;
        require_request_target_owned(&admin, "approve ticket request", id.0).await?;

        let uid = admin_user_id(&admin);
        match approve_ticket_request(&admin.services().db, id.0, uid).await? {
            Some(request) => {
                match batch_resolve_ticket_request_names(&admin.services().db, vec![request])
                    .await?
                    .pop()
                {
                    Some(details) => Ok(ApproveTicketRequestResponse::Ok(Json(details))),
                    // The row was resolved but has since gone.
                    None => Ok(ApproveTicketRequestResponse::NotFound),
                }
            }
            None => Ok(ApproveTicketRequestResponse::NotFound),
        }
    }

    #[oai(
        path = "/ticket-requests/:id/deny",
        method = "post",
        operation_id = "deny_ticket_request"
    )]
    async fn api_deny_ticket_request(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        body: Json<DenyTicketRequestBody>,
    ) -> Result<DenyTicketRequestResponse, WarpgateError> {
        admin.require(AdminPermission::TicketRequestsManage)?;
        require_request_target_owned(&admin, "deny ticket request", id.0).await?;

        let uid = admin_user_id(&admin);
        match deny_ticket_request(&admin.services().db, id.0, uid, body.reason.clone()).await? {
            Some(request) => {
                match batch_resolve_ticket_request_names(&admin.services().db, vec![request])
                    .await?
                    .pop()
                {
                    Some(details) => Ok(DenyTicketRequestResponse::Ok(Json(details))),
                    // The row was resolved but has since gone.
                    None => Ok(DenyTicketRequestResponse::NotFound),
                }
            }
            None => Ok(DenyTicketRequestResponse::NotFound),
        }
    }
}

#[cfg(test)]
mod target_owner_tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, EntityTrait};
    use time::OffsetDateTime;
    use warpgate_common::TargetId;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::TicketRequest::TicketRequestStatus;
    use warpgate_db_entities::{Target, TicketRequest};

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_target, insert_user, services, setup_db, user_token_for,
    };

    async fn request_on(
        db: &sea_orm::DatabaseConnection,
        user: UserId,
        target: TargetId,
        creator: Option<UserId>,
    ) -> Uuid {
        Target::ActiveModel {
            id: Set(target),
            creator_user_id: Set(creator),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        let id = Uuid::new_v4();
        TicketRequest::ActiveModel {
            id: Set(id),
            user_id: Set(user),
            target_id: Set(target),
            requested_duration_seconds: Set(None),
            description: Set(String::new()),
            status: Set(TicketRequestStatus::Pending),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(None),
            deny_reason: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn status(db: &sea_orm::DatabaseConnection, id: Uuid) -> TicketRequestStatus {
        TicketRequest::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .status
    }

    #[tokio::test]
    async fn a_limited_user_resolves_ticket_requests_only_on_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let user = insert_user(&db, "requester").await.id;
        let own = request_on(&db, user, insert_target(&db, "own").await.id, Some(svc_id)).await;
        let by_other = request_on(
            &db,
            user,
            insert_target(&db, "by-other").await.id,
            Some(UserId(Uuid::new_v4())),
        )
        .await;
        let unowned = request_on(&db, user, insert_target(&db, "unowned").await.id, None).await;
        let deny = || Json(DenyTicketRequestBody { reason: None });

        for id in [by_other, unowned] {
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_approve_ticket_request(limited, Path(id)).await,
                Err(WarpgateError::TargetNotOwned)
            ));
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_deny_ticket_request(limited, Path(id), deny()).await,
                Err(WarpgateError::TargetNotOwned)
            ));
            assert_eq!(status(&db, id).await, TicketRequestStatus::Pending);
        }
        let limited = admin_as(&services, svc()).await;
        assert!(
            Api.api_deny_ticket_request(limited, Path(own), deny())
                .await
                .is_ok()
        );
        assert_eq!(status(&db, own).await, TicketRequestStatus::Denied);

        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            Api.api_deny_ticket_request(admin, Path(unowned), deny())
                .await
                .is_ok()
        );
        assert_eq!(status(&db, unowned).await, TicketRequestStatus::Denied);
    }
}
