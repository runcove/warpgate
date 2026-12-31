use std::collections::HashMap;

use anyhow::Context;
use poem::session::Session;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QuerySelect};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
use warpgate_common::{AdminPermission, TargetId, UserId, WarpgateError};
use warpgate_common_http::auth::web_reauth_required;
use warpgate_common_http::errors::bad_request;
use warpgate_core::logging::AuditEvent;
use warpgate_db_entities::{Target, Ticket, User};

use super::AdminContext;
use crate::api::common::{limited_caller_target_ids, require_target_owned};

pub struct Api;

#[derive(Object)]
#[oai(rename = "Ticket")]
pub struct TicketModel {
    pub id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub description: String,
    pub target_id: TargetId,
    pub target: String,
    pub uses_left: Option<i16>,
    pub self_service: bool,
    pub expiry: Option<OffsetDateTime>,
    pub created: OffsetDateTime,
}

impl TicketModel {
    fn new(ticket: Ticket::Model, username: String, target: String) -> Self {
        Self {
            id: ticket.id,
            user_id: ticket.user_id,
            username,
            description: ticket.description,
            target_id: ticket.target_id,
            target,
            uses_left: ticket.uses_left,
            expiry: ticket.expiry,
            created: ticket.created,
            self_service: ticket.origin.is_self_service(),
        }
    }
}

#[derive(ApiResponse)]
pub(crate) enum GetTicketsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TicketModel>>),
}

#[derive(Object)]
pub(crate) struct CreateTicketRequest {
    pub(crate) username: Option<String>,
    pub(crate) user_id: Option<UserId>,
    pub(crate) target_id: Option<TargetId>,
    pub(crate) target_name: Option<String>,
    pub(crate) expiry: Option<OffsetDateTime>,
    pub(crate) number_of_uses: Option<i16>,
    pub(crate) description: Option<String>,
}

#[derive(Object)]
pub(crate) struct TicketAndSecret {
    ticket: TicketModel,
    secret: String,
}

#[derive(ApiResponse)]
pub(crate) enum CreateTicketResponse {
    #[oai(status = 201)]
    Created(Json<TicketAndSecret>),

    #[oai(status = 401)]
    ReauthRequired,

    #[oai(status = 400)]
    BadRequest(Json<String>),

    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(path = "/tickets", method = "get", operation_id = "get_tickets")]
    pub(crate) async fn api_get_all_tickets(
        &self,
        admin: AdminContext,
    ) -> Result<GetTicketsResponse, WarpgateError> {
        use warpgate_db_entities::Ticket;

        let db = &admin.services().db;
        let mut tickets = Ticket::Entity::find().all(db).await?;
        if let Some(own) = limited_caller_target_ids(&admin).await? {
            tickets.retain(|ticket| own.contains(&ticket.target_id));
        }
        // Each table is read once: two queries per ticket keep several CPU cores
        // busy for seconds when there are more than a thousand.
        let usernames: HashMap<UserId, String> = User::Entity::find()
            .select_only()
            .columns([User::Column::Id, User::Column::Username])
            .into_tuple()
            .all(db)
            .await?
            .into_iter()
            .collect();
        let target_names: HashMap<TargetId, String> = Target::Entity::find()
            .select_only()
            .columns([Target::Column::Id, Target::Column::Name])
            .into_tuple()
            .all(db)
            .await?
            .into_iter()
            .collect();
        let tickets = tickets
            .into_iter()
            .map(|ticket| {
                let username = usernames.get(&ticket.user_id).cloned().ok_or_else(|| {
                    WarpgateError::InconsistentState("ticket user not found".into())
                })?;
                let target = target_names
                    .get(&ticket.target_id)
                    .cloned()
                    .ok_or_else(|| {
                        WarpgateError::InconsistentState("ticket target not found".into())
                    })?;
                Ok(TicketModel::new(ticket, username, target))
            })
            .collect::<Result<_, WarpgateError>>()?;
        Ok(GetTicketsResponse::Ok(Json(tickets)))
    }

    #[oai(path = "/tickets", method = "post", operation_id = "create_ticket")]
    pub(crate) async fn api_create_ticket(
        &self,
        session: &Session,
        admin: AdminContext,
        body: Json<CreateTicketRequest>,
    ) -> Result<CreateTicketResponse, WarpgateError> {
        use warpgate_db_entities::Ticket;

        admin.require(AdminPermission::TicketsCreate)?;

        if web_reauth_required(&admin, session).await? {
            return Ok(CreateTicketResponse::ReauthRequired);
        }

        let db = &admin.services().db;

        let Some(user) = (if let Some(user_id) = body.user_id {
            User::Entity::find_by_id(user_id).one(db).await?
        } else if let Some(username) = &body.username {
            User::Entity::resolve_username(db, username).await?
        } else {
            return Ok(CreateTicketResponse::BadRequest(bad_request(
                "user_id or username is required",
            )));
        }) else {
            return Ok(CreateTicketResponse::NotFound);
        };

        let Some(target) = (if let Some(target_id) = body.target_id {
            Target::Entity::find_by_id(target_id).one(db).await?
        } else if let Some(target_name) = &body.target_name {
            Target::Entity::find()
                .filter(Target::Column::Name.eq(target_name.clone()))
                .one(db)
                .await?
        } else {
            return Ok(CreateTicketResponse::BadRequest(bad_request(
                "target_id or target_name is required",
            )));
        }) else {
            return Ok(CreateTicketResponse::NotFound);
        };

        // A ticket opens only its target, so the target alone decides: a limited
        // caller names any user, on a target it created.
        require_target_owned(&admin, "create ticket", target.id).await?;

        let secret = generate_ticket_secret();
        let values = Ticket::ActiveModel {
            id: Set(Uuid::new_v4()),
            secret_hash: Set(hash_secret(secret.expose_secret())),
            user_id: Set(user.id),
            target_id: Set(target.id),
            created: Set(OffsetDateTime::now_utc()),
            expiry: Set(body.expiry),
            uses_left: Set(body.number_of_uses),
            description: Set(body.description.clone().unwrap_or_default()),
            origin: Set(Ticket::TicketOrigin::AdminIssued),
        };

        let ticket = values.insert(db).await.context("Error saving ticket")?;

        AuditEvent::TicketCreated {
            ticket_id: ticket.id,
            user_id: user.id,
            username: user.username.clone(),
            target: target.name.clone(),
            actor_user_id: admin.auth.user_id(),
            actor_username: admin.auth.username().cloned(),
        }
        .emit();

        Ok(CreateTicketResponse::Created(Json(TicketAndSecret {
            secret: secret.expose_secret().clone(),
            ticket: TicketModel::new(ticket, user.username, target.name),
        })))
    }
}

#[cfg(test)]
mod target_owner_tests {
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_target, insert_user, insert_user_with_role, services, setup_db,
        user_token_for,
    };

    fn ticket_for(user_id: UserId, target_id: TargetId) -> Json<CreateTicketRequest> {
        Json(CreateTicketRequest {
            username: None,
            user_id: Some(user_id),
            target_id: Some(target_id),
            target_name: None,
            expiry: None,
            number_of_uses: None,
            description: None,
        })
    }

    async fn set_creator(db: &sea_orm::DatabaseConnection, target: TargetId, creator: UserId) {
        Target::ActiveModel {
            id: Set(target),
            creator_user_id: Set(Some(creator)),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_limited_user_issues_and_lists_tickets_only_for_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let holder = insert_user_with_role(&db, "team-a/ops").await;
        let own = insert_target(&db, "own").await;
        set_creator(&db, own.id, svc_id).await;
        let by_other = insert_target(&db, "by-other").await;
        set_creator(&db, by_other.id, UserId(Uuid::new_v4())).await;
        let unowned = insert_target(&db, "unowned").await;
        let session = Session::default();

        for target in [&by_other, &unowned] {
            let limited = admin_as(&services, svc()).await;
            let result = Api
                .api_create_ticket(&session, limited, ticket_for(holder.id, target.id))
                .await;
            assert!(matches!(result, Err(WarpgateError::TargetNotOwned)));
        }
        assert_eq!(Ticket::Entity::find().all(&db).await.unwrap().len(), 0);

        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            Api.api_create_ticket(&session, limited, ticket_for(holder.id, own.id))
                .await,
            Ok(CreateTicketResponse::Created(_))
        ));
        // Callers that are not limited issue tickets for any target.
        for auth in [
            RequestAuthorization::AdminToken,
            user_token_for("other", UserId(Uuid::new_v4())),
        ] {
            for target in [&by_other, &unowned] {
                let admin = admin_as(&services, auth.clone()).await;
                assert!(matches!(
                    Api.api_create_ticket(&session, admin, ticket_for(holder.id, target.id))
                        .await,
                    Ok(CreateTicketResponse::Created(_))
                ));
            }
        }

        let count = |auth| async {
            let GetTicketsResponse::Ok(Json(tickets)) = Api
                .api_get_all_tickets(admin_as(&services, auth).await)
                .await
                .unwrap();
            tickets
        };
        let seen = count(svc()).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].target_id, own.id);
        assert_eq!(count(RequestAuthorization::AdminToken).await.len(), 5);
        assert_eq!(
            count(user_token_for("other", UserId(Uuid::new_v4())))
                .await
                .len(),
            5
        );
    }

    #[tokio::test]
    async fn the_list_names_each_tickets_own_user_and_target() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let session = Session::default();
        let users = [insert_user(&db, "ann").await, insert_user(&db, "bo").await];
        let targets = [
            insert_target(&db, "one").await,
            insert_target(&db, "two").await,
        ];
        for user in &users {
            for target in &targets {
                let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
                assert!(matches!(
                    Api.api_create_ticket(&session, admin, ticket_for(user.id, target.id))
                        .await,
                    Ok(CreateTicketResponse::Created(_))
                ));
            }
        }

        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        let GetTicketsResponse::Ok(Json(tickets)) = Api.api_get_all_tickets(admin).await.unwrap();
        let mut listed: Vec<_> = tickets
            .into_iter()
            .map(|ticket| {
                let user = users.iter().find(|user| user.id == ticket.user_id).unwrap();
                let target = targets.iter().find(|t| t.id == ticket.target_id).unwrap();
                assert_eq!(ticket.username, user.username);
                assert_eq!(ticket.target, target.name);
                (ticket.username, ticket.target)
            })
            .collect();
        listed.sort();
        let expected = [("ann", "one"), ("ann", "two"), ("bo", "one"), ("bo", "two")];
        assert_eq!(listed, expected.map(|(u, t)| (u.to_owned(), t.to_owned())));
    }

    #[tokio::test]
    async fn a_limited_user_issues_tickets_for_any_user_on_its_own_target_only() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let own = insert_target(&db, "own").await;
        set_creator(&db, own.id, svc_id).await;
        let by_other = insert_target(&db, "by-other").await;
        set_creator(&db, by_other.id, UserId(Uuid::new_v4())).await;
        let session = Session::default();

        let outside = insert_user_with_role(&db, "team-c/ops").await;
        let no_role = insert_user(&db, "no-role").await;
        for user in [&outside, &no_role] {
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_create_ticket(&session, limited, ticket_for(user.id, own.id))
                    .await,
                Ok(CreateTicketResponse::Created(_))
            ));
            let mut by_name = ticket_for(user.id, own.id);
            by_name.user_id = None;
            by_name.username = Some(user.username.clone());
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_create_ticket(&session, limited, by_name).await,
                Ok(CreateTicketResponse::Created(_))
            ));
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                Api.api_create_ticket(&session, limited, ticket_for(user.id, by_other.id))
                    .await,
                Err(WarpgateError::TargetNotOwned)
            ));
        }
        let tickets = Ticket::Entity::find().all(&db).await.unwrap();
        assert_eq!(tickets.len(), 4);
        assert!(tickets.iter().all(|ticket| ticket.target_id == own.id));
    }
}

/// The calls the limited service account makes, in the order it makes them,
/// run end to end as that user.
#[cfg(test)]
mod limited_user_sequence_tests {
    use poem::IntoResponse;
    use poem_openapi::param::Path;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    use warpgate_common_http::RequestAuthorization;
    use warpgate_core::resources::targets::TargetDataRequest;
    use warpgate_db_entities::{Target, TargetRoleAssignment};

    use super::*;
    use crate::api::roles::DetailApi as RoleDetailApi;
    use crate::api::targets::{DetailApi, ListApi, RolesApi};
    use crate::api::test_support::{
        admin_as, insert_role, insert_user_by, services, setup_db, user_token_for,
    };
    use crate::api::tickets_detail::Api as TicketDetailApi;

    fn request(name: &str) -> Json<TargetDataRequest> {
        Json(TargetDataRequest {
            name: name.into(),
            description: None,
            options: serde_json::from_value(serde_json::json!({"http": {"url": "http://h"}}))
                .unwrap(),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        })
    }

    /// The JSON array a handler's response carries, and its status.
    async fn json_list(response: impl IntoResponse) -> Vec<serde_json::Value> {
        let response = response.into_response();
        assert!(response.status().is_success());
        let body = response.into_body().into_string().await.unwrap();
        serde_json::from_str(&body).unwrap()
    }

    #[tokio::test]
    async fn a_limited_user_runs_its_whole_target_lifecycle() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let role = insert_role(&db, "team-a/ops").await;
        let holder = insert_user_by(&db, "holder", Some(svc_id)).await;
        let session = Session::default();

        // A target someone else made stays out of sight throughout.
        ListApi
            .api_create_target(
                admin_as(&services, RequestAuthorization::AdminToken).await,
                request("elsewhere"),
            )
            .await
            .unwrap();

        // create
        ListApi
            .api_create_target(admin_as(&services, svc()).await, request("vm-1"))
            .await
            .unwrap();
        let target = Target::Entity::find()
            .filter(Target::Column::Name.eq("vm-1"))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(target.creator_user_id, Some(svc_id));

        // rename
        DetailApi
            .api_update_target(
                admin_as(&services, svc()).await,
                request("vm-1-renamed"),
                Path(target.id),
            )
            .await
            .unwrap();
        // attach to an in-prefix role
        RolesApi
            .api_add_target_role(
                admin_as(&services, svc()).await,
                Path(target.id),
                Path(role.id),
            )
            .await
            .unwrap();
        assert!(
            TargetRoleAssignment::Entity::find_by_id((target.id, role.id))
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
        let roles = json_list(
            RolesApi
                .api_get_target_roles(admin_as(&services, svc()).await, Path(target.id))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(roles.len(), 1);
        let role_targets = json_list(
            RoleDetailApi
                .api_get_role_targets(admin_as(&services, svc()).await, Path(role.id))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(role_targets.len(), 1);
        assert_eq!(role_targets[0]["name"], "vm-1-renamed");

        // ticket create, list
        Api.api_create_ticket(
            &session,
            admin_as(&services, svc()).await,
            Json(CreateTicketRequest {
                username: Some("holder".into()),
                user_id: None,
                target_id: Some(target.id),
                target_name: None,
                expiry: None,
                number_of_uses: None,
                description: None,
            }),
        )
        .await
        .unwrap();
        let tickets = json_list(
            Api.api_get_all_tickets(admin_as(&services, svc()).await)
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(tickets.len(), 1);
        assert_eq!(tickets[0]["user_id"], holder.id.to_string());
        let ticket_id: Uuid = tickets[0]["id"].as_str().unwrap().parse().unwrap();

        // ticket delete, detach, delete
        TicketDetailApi
            .api_delete_ticket(admin_as(&services, svc()).await, Path(ticket_id))
            .await
            .unwrap();
        assert_eq!(Ticket::Entity::find().all(&db).await.unwrap().len(), 0);
        RolesApi
            .api_delete_target_role(
                admin_as(&services, svc()).await,
                Path(target.id),
                Path(role.id),
            )
            .await
            .unwrap();
        assert!(
            TargetRoleAssignment::Entity::find_by_id((target.id, role.id))
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        DetailApi
            .api_delete_target(admin_as(&services, svc()).await, Path(target.id))
            .await
            .unwrap();
        assert!(
            Target::Entity::find_by_id(target.id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
        // The other target is untouched.
        assert!(
            Target::Entity::find()
                .filter(Target::Column::Name.eq("elsewhere"))
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
    }
}
