use poem_openapi::param::Path;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::EntityTrait;
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{Target, User};

use super::AdminContext;
use crate::api::common::require_target_owned;

pub struct Api;

#[derive(ApiResponse)]
pub(crate) enum DeleteTicketResponse {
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
    pub(crate) async fn api_delete_ticket(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteTicketResponse, WarpgateError> {
        use warpgate_db_entities::Ticket;

        admin.require(AdminPermission::TicketsDelete)?;

        let db = &admin.services().db;

        let Some(ticket) = Ticket::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteTicketResponse::NotFound);
        };

        require_target_owned(&admin, "delete ticket", ticket.target_id).await?;

        let user = User::Entity::find_by_id(ticket.user_id).one(db).await?;

        let target = Target::Entity::find_by_id(ticket.target_id).one(db).await?;

        if let (Some(user), Some(target)) = (user, target) {
            AuditEvent::TicketDeleted {
                ticket_id: ticket.id,
                user_id: user.id,
                username: user.username,
                target: target.name,
                actor_user_id: admin.auth.user_id(),
                actor_username: admin.auth.username().cloned(),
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
mod target_owner_tests {
    use sea_orm::ActiveModelTrait;
    use sea_orm::ActiveValue::Set;
    use time::OffsetDateTime;
    use warpgate_common::{TargetId, UserId};
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::Ticket;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_target, insert_user, services, setup_db, user_token_for,
    };

    async fn ticket_on(
        db: &sea_orm::DatabaseConnection,
        user: UserId,
        target: TargetId,
        creator: Option<UserId>,
    ) -> Uuid {
        warpgate_db_entities::Target::ActiveModel {
            id: Set(target),
            creator_user_id: Set(creator),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        let id = Uuid::new_v4();
        Ticket::ActiveModel {
            id: Set(id),
            secret_hash: Set("hash".into()),
            user_id: Set(user),
            target_id: Set(target),
            created: Set(OffsetDateTime::now_utc()),
            expiry: Set(None),
            uses_left: Set(None),
            description: Set(String::new()),
            origin: Set(Ticket::TicketOrigin::AdminIssued),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn a_limited_user_deletes_only_tickets_on_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let holder = insert_user(&db, "holder").await.id;
        let own = ticket_on(
            &db,
            holder,
            insert_target(&db, "own").await.id,
            Some(svc_id),
        )
        .await;
        let by_other = ticket_on(
            &db,
            holder,
            insert_target(&db, "by-other").await.id,
            Some(UserId(Uuid::new_v4())),
        )
        .await;
        let unowned = ticket_on(&db, holder, insert_target(&db, "unowned").await.id, None).await;
        let present = |id| {
            let db = db.clone();
            async move {
                Ticket::Entity::find_by_id(id)
                    .one(&db)
                    .await
                    .unwrap()
                    .is_some()
            }
        };

        for id in [by_other, unowned] {
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_delete_ticket(limited, Path(id)).await,
                Err(WarpgateError::TargetNotOwned)
            ));
            assert!(present(id).await);
        }
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_delete_ticket(limited, Path(own)).await,
            Ok(DeleteTicketResponse::Deleted)
        ));
        assert!(!present(own).await);

        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            Api.api_delete_ticket(admin, Path(unowned)).await,
            Ok(DeleteTicketResponse::Deleted)
        ));
        let other = admin_as(&services, user_token_for("other", UserId(Uuid::new_v4()))).await;
        assert!(matches!(
            Api.api_delete_ticket(other, Path(by_other)).await,
            Ok(DeleteTicketResponse::Deleted)
        ));
    }
}
