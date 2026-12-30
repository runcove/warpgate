use poem_openapi::param::Path;
use poem_openapi::payload::{Json, PlainText};
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::EntityTrait;
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::ticket_requests::{
    ResolveTicketRequestError, approve_ticket_request, deny_ticket_request,
};
use warpgate_db_entities::TicketRequest;
use warpgate_db_entities::TicketRequest::TicketRequestStatus;

use super::AdminContext;
use crate::api::common::require_target_owned;
use crate::api::ticket_request_details::{
    TicketRequestDetails, batch_resolve_ticket_request_names,
};
use crate::approvals::require_may_approve_for;

/// The request, if there is one. Holds a caller limited to the targets it
/// created to the request's target.
async fn find_request_on_owned_target(
    admin: &AdminContext,
    action: &str,
    request_id: Uuid,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .one(&admin.services().db)
        .await?
    else {
        return Ok(None);
    };
    require_target_owned(admin, action, request.target_id).await?;
    Ok(Some(request))
}

/// What the administrator who came second is told.
fn already_resolved(status: &TicketRequestStatus) -> PlainText<String> {
    PlainText(
        match status {
            TicketRequestStatus::Approved => "This request was already approved",
            TicketRequestStatus::Denied => "This request was already denied",
            TicketRequestStatus::Pending => "This request was already answered",
        }
        .into(),
    )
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
    /// Ticket requests are switched off, for the target or altogether, or the
    /// request is the administrator's own and they may not edit targets
    #[oai(status = 403)]
    SwitchedOff(PlainText<String>),
    #[oai(status = 404)]
    NotFound,
    /// The request was approved or denied before
    #[oai(status = 409)]
    AlreadyResolved(PlainText<String>),
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum DenyTicketRequestResponse {
    #[oai(status = 200)]
    Ok(Json<TicketRequestDetails>),
    #[oai(status = 404)]
    NotFound,
    /// The request was approved or denied before
    #[oai(status = 409)]
    AlreadyResolved(PlainText<String>),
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
        let Some(request) =
            find_request_on_owned_target(&admin, "approve ticket request", id.0).await?
        else {
            return Ok(ApproveTicketRequestResponse::NotFound);
        };
        // An answered request is answered whoever asks.
        if request.status == TicketRequestStatus::Pending {
            require_may_approve_for(&admin, request.user_id).await?;
        }

        let uid = admin_user_id(&admin);
        match approve_ticket_request(&admin.services().db, id.0, uid).await {
            Ok(request) => {
                match batch_resolve_ticket_request_names(&admin.services().db, vec![request])
                    .await?
                    .pop()
                {
                    Some(details) => Ok(ApproveTicketRequestResponse::Ok(Json(details))),
                    // The row was resolved but has since gone.
                    None => Ok(ApproveTicketRequestResponse::NotFound),
                }
            }
            Err(ResolveTicketRequestError::NotFound) => Ok(ApproveTicketRequestResponse::NotFound),
            Err(ResolveTicketRequestError::AlreadyResolved(status)) => Ok(
                ApproveTicketRequestResponse::AlreadyResolved(already_resolved(&status)),
            ),
            Err(ResolveTicketRequestError::SwitchedOff(off)) => Ok(
                ApproveTicketRequestResponse::SwitchedOff(PlainText(off.to_string())),
            ),
            Err(ResolveTicketRequestError::Internal(e)) => Err(e),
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
        find_request_on_owned_target(&admin, "deny ticket request", id.0).await?;

        let uid = admin_user_id(&admin);
        match deny_ticket_request(&admin.services().db, id.0, uid, body.reason.clone()).await {
            Ok(request) => {
                match batch_resolve_ticket_request_names(&admin.services().db, vec![request])
                    .await?
                    .pop()
                {
                    Some(details) => Ok(DenyTicketRequestResponse::Ok(Json(details))),
                    // The row was resolved but has since gone.
                    None => Ok(DenyTicketRequestResponse::NotFound),
                }
            }
            Err(ResolveTicketRequestError::NotFound) => Ok(DenyTicketRequestResponse::NotFound),
            Err(ResolveTicketRequestError::AlreadyResolved(status)) => Ok(
                DenyTicketRequestResponse::AlreadyResolved(already_resolved(&status)),
            ),
            // Denying does not ask for the settings.
            Err(ResolveTicketRequestError::SwitchedOff(off)) => {
                Err(WarpgateError::InvalidRequest(off.to_string()))
            }
            Err(ResolveTicketRequestError::Internal(e)) => Err(e),
        }
    }
}

#[cfg(test)]
mod target_owner_tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, EntityTrait};
    use time::OffsetDateTime;
    use warpgate_common::TargetId;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_db_entities::{
        AdminRole, Parameters, Target, TicketRequest, UserAdminRoleAssignment,
    };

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

    async fn self_service(db: &sea_orm::DatabaseConnection, enabled: bool) {
        let mut parameters: Parameters::ActiveModel =
            Parameters::Entity::get(db).await.unwrap().into();
        parameters.ticket_self_service_enabled = Set(enabled);
        parameters.update(db).await.unwrap();
    }

    /// An administrator approves their own request only with the permission to
    /// edit targets, and may always deny it. The admin token has no requests
    /// of its own.
    #[tokio::test]
    async fn an_own_request_is_approved_only_by_one_who_may_edit_targets() {
        let db = setup_db().await;
        self_service(&db, true).await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let bob = insert_user(&db, "bob").await;
        let role = AdminRole::Entity::find().one(&db).await.unwrap().unwrap();
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(alice.id),
            admin_role_id: Set(role.id),
        }
        .insert(&db)
        .await
        .unwrap();
        let may_edit_targets = async |allowed| {
            AdminRole::ActiveModel {
                id: Set(role.id),
                targets_edit: Set(allowed),
                ..Default::default()
            }
            .update(&db)
            .await
            .unwrap();
        };
        let target = insert_target(&db, "web").await.id;
        let as_alice = async || {
            admin_as(
                &services,
                RequestAuthorization::Session(SessionAuthorization::User {
                    user_id: alice.id,
                    username: "alice".into(),
                }),
            )
            .await
        };
        let deny = || Json(DenyTicketRequestBody { reason: None });

        may_edit_targets(false).await;
        let own = request_on(&db, alice.id, target, None).await;
        assert!(matches!(
            Api.api_approve_ticket_request(as_alice().await, Path(own))
                .await,
            Err(WarpgateError::OwnRequestApproval)
        ));
        assert_eq!(status(&db, own).await, TicketRequestStatus::Pending);
        let of_bob = request_on(&db, bob.id, target, None).await;
        assert!(matches!(
            Api.api_approve_ticket_request(as_alice().await, Path(of_bob))
                .await,
            Ok(ApproveTicketRequestResponse::Ok(_))
        ));
        assert!(matches!(
            Api.api_deny_ticket_request(as_alice().await, Path(own), deny())
                .await,
            Ok(DenyTicketRequestResponse::Ok(_))
        ));
        assert!(matches!(
            Api.api_approve_ticket_request(as_alice().await, Path(own))
                .await,
            Ok(ApproveTicketRequestResponse::AlreadyResolved(_))
        ));

        may_edit_targets(true).await;
        let own = request_on(&db, alice.id, target, None).await;
        assert!(matches!(
            Api.api_approve_ticket_request(as_alice().await, Path(own))
                .await,
            Ok(ApproveTicketRequestResponse::Ok(_))
        ));

        let own = request_on(&db, alice.id, target, None).await;
        let token = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            Api.api_approve_ticket_request(token, Path(own)).await,
            Ok(ApproveTicketRequestResponse::Ok(_))
        ));
    }

    /// The answers tell an administrator why nothing was changed.
    #[tokio::test]
    async fn a_refused_answer_says_why() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let user = insert_user(&db, "requester").await.id;
        let id = request_on(&db, user, insert_target(&db, "web").await.id, None).await;
        let admin = async || admin_as(&services, RequestAuthorization::AdminToken).await;
        let deny = || Json(DenyTicketRequestBody { reason: None });

        self_service(&db, false).await;
        match Api
            .api_approve_ticket_request(admin().await, Path(id))
            .await
        {
            Ok(ApproveTicketRequestResponse::SwitchedOff(PlainText(text))) => {
                assert_eq!(text, "Self-service tickets are not enabled");
            }
            _ => panic!("approved although switched off"),
        }
        assert!(matches!(
            Api.api_deny_ticket_request(admin().await, Path(id), deny())
                .await,
            Ok(DenyTicketRequestResponse::Ok(_))
        ));
        match Api
            .api_approve_ticket_request(admin().await, Path(id))
            .await
        {
            Ok(ApproveTicketRequestResponse::AlreadyResolved(PlainText(text))) => {
                assert_eq!(text, "This request was already denied");
            }
            _ => panic!("approved although denied"),
        }
        match Api
            .api_deny_ticket_request(admin().await, Path(id), deny())
            .await
        {
            Ok(DenyTicketRequestResponse::AlreadyResolved(PlainText(text))) => {
                assert_eq!(text, "This request was already denied");
            }
            _ => panic!("denied twice"),
        }
        assert!(matches!(
            Api.api_approve_ticket_request(admin().await, Path(Uuid::new_v4()))
                .await,
            Ok(ApproveTicketRequestResponse::NotFound)
        ));
        assert!(matches!(
            Api.api_deny_ticket_request(admin().await, Path(Uuid::new_v4()), deny())
                .await,
            Ok(DenyTicketRequestResponse::NotFound)
        ));
    }
}
