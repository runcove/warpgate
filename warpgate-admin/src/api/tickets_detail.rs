use poem_openapi::param::Path;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::EntityTrait;
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{Target, User};

use super::AdminContext;
use crate::api::common::require_not_role_limited;

pub struct Api;

#[derive(ApiResponse)]
enum DeleteTicketResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/tickets/:id",
        method = "delete",
        operation_id = "delete_ticket"
    )]
    async fn api_delete_ticket(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteTicketResponse, WarpgateError> {
        use warpgate_db_entities::Ticket;

        admin.require(AdminPermission::TicketsDelete)?;
        require_not_role_limited(&admin, "delete ticket").await?;

        let db = &admin.services().db;

        let Some(ticket) = Ticket::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteTicketResponse::NotFound);
        };

        let user = User::Entity::find_by_id(ticket.user_id).one(db).await?;

        let target = Target::Entity::find_by_id(ticket.target_id).one(db).await?;

        if let (Some(user), Some(target)) = (user, target) {
            AuditEvent::TicketDeleted {
                ticket_id: ticket.id,
                user_id: user.id,
                username: user.username,
                target: target.name,
                actor_user_id: admin.auth.user_id(),
            }
            .emit();
        }

        admin
            .services()
            .delete_ticket_closing_sessions(ticket.id)
            .await?;
        Ok(DeleteTicketResponse::Deleted)
    }
}

#[cfg(test)]
mod role_limit_tests {
    use super::*;
    use crate::api::test_support::{admin_as, services, setup_db, user_token};

    #[tokio::test]
    async fn a_limited_user_cannot_delete_a_ticket() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let limited = admin_as(&services, user_token("svc")).await;
        let result = Api.api_delete_ticket(limited, Path(Uuid::new_v4())).await;
        assert!(matches!(
            result,
            Err(WarpgateError::AccessRolePrefixLimited)
        ));
        // Not limited: the request goes on and finds no such ticket.
        let other = admin_as(&services, user_token("other")).await;
        assert!(matches!(
            Api.api_delete_ticket(other, Path(Uuid::new_v4())).await,
            Ok(DeleteTicketResponse::NotFound)
        ));
    }
}
