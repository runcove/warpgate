use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{EntityTrait, QueryOrder};
use tracing::warn;
use warpgate_common::{AdminPermission, TargetGroupId, WarpgateError};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::resources::target_groups::{self as store, TargetGroupDataRequest};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::TargetGroup;

use super::AdminContext;
use crate::api::common::{audited, caller_prefix, require_target_group_names};

#[derive(ApiResponse)]
enum GetTargetGroupsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetGroup::Model>>),
}

#[derive(ApiResponse)]
enum CreateTargetGroupResponse {
    #[oai(status = 201)]
    Created(Json<TargetGroup::Model>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/target-groups",
        method = "get",
        operation_id = "list_target_groups"
    )]
    async fn api_list_target_groups(
        &self,
        admin: AdminContext,
    ) -> Result<GetTargetGroupsResponse, WarpgateError> {
        let db = &admin.services().db;
        let mut groups = TargetGroup::Entity::find()
            .order_by_asc(TargetGroup::Column::Name)
            .all(db)
            .await?;
        // A limited caller sees only the groups inside its prefix.
        if let Some(prefix) = caller_prefix(&admin).await {
            groups.retain(|group| group.name.starts_with(&prefix));
        }

        Ok(GetTargetGroupsResponse::Ok(Json(groups)))
    }

    #[oai(
        path = "/target-groups",
        method = "post",
        operation_id = "create_target_group"
    )]
    async fn api_create_target_group(
        &self,
        admin: AdminContext,
        body: Json<TargetGroupDataRequest>,
    ) -> Result<CreateTargetGroupResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsCreate)?;
        require_target_group_names(&admin, "create target group", &[&body.name]).await?;

        match store::create(&admin.services().db, Actor::Admin, &body).await {
            Ok(group) => Ok(CreateTargetGroupResponse::Created(Json(
                audited(&admin, group).await,
            ))),
            Err(ResourceError::EmptyName) => Ok(CreateTargetGroupResponse::BadRequest(
                invalid_field("name", "target group name is empty"),
            )),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(ApiResponse)]
enum GetTargetGroupResponse {
    #[oai(status = 200)]
    Ok(Json<TargetGroup::Model>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum UpdateTargetGroupResponse {
    #[oai(status = 200)]
    Ok(Json<TargetGroup::Model>),
    #[oai(status = 400)]
    BadRequest,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteTargetGroupResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 409)]
    Conflict(Json<String>),

    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/target-groups/:id",
        method = "get",
        operation_id = "get_target_group"
    )]
    async fn api_get_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
    ) -> Result<GetTargetGroupResponse, WarpgateError> {
        let db = &admin.services().db;
        let group = TargetGroup::Entity::find_by_id(id.0).one(db).await?;
        let visible = match caller_prefix(&admin).await {
            Some(prefix) => group.filter(|group| group.name.starts_with(&prefix)),
            None => group,
        };

        match visible {
            Some(group) => Ok(GetTargetGroupResponse::Ok(Json(group))),
            None => Ok(GetTargetGroupResponse::NotFound),
        }
    }

    #[oai(
        path = "/target-groups/:id/release",
        method = "post",
        operation_id = "release_target_group"
    )]
    async fn api_release_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
    ) -> Result<GetTargetGroupResponse, WarpgateError> {
        super::gitops::release_managed::<TargetGroup::Entity>(&admin, id.0).await?;
        self.api_get_target_group(admin, id).await
    }

    #[oai(
        path = "/target-groups/:id",
        method = "put",
        operation_id = "update_target_group"
    )]
    async fn api_update_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
        body: Json<TargetGroupDataRequest>,
    ) -> Result<UpdateTargetGroupResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        let Some(current) = TargetGroup::Entity::find_by_id(id.0)
            .one(&admin.services().db)
            .await?
        else {
            return Ok(UpdateTargetGroupResponse::NotFound);
        };
        require_target_group_names(&admin, "update target group", &[&current.name, &body.name])
            .await?;

        match store::update(&admin.services().db, Actor::Admin, id.0, &body).await {
            Ok(group) => Ok(UpdateTargetGroupResponse::Ok(Json(
                audited(&admin, group).await,
            ))),
            Err(ResourceError::EmptyName) => {
                warn!("Rejecting request: target group name is empty");
                Ok(UpdateTargetGroupResponse::BadRequest)
            }
            Err(ResourceError::NotFound) => Ok(UpdateTargetGroupResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(UpdateTargetGroupResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/target-groups/:id",
        method = "delete",
        operation_id = "delete_target_group"
    )]
    async fn api_delete_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
    ) -> Result<DeleteTargetGroupResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsDelete)?;
        let Some(current) = TargetGroup::Entity::find_by_id(id.0)
            .one(&admin.services().db)
            .await?
        else {
            return Ok(DeleteTargetGroupResponse::NotFound);
        };
        require_target_group_names(&admin, "delete target group", &[&current.name]).await?;

        match store::delete(&admin.services().db, Actor::Admin, id.0).await {
            Ok(group) => {
                audited(&admin, group).await;
                Ok(DeleteTargetGroupResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteTargetGroupResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteTargetGroupResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod role_prefix_tests {
    use sea_orm::{ColumnTrait, QueryFilter};
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, services, setup_db, user_token_for};

    fn request(name: &str) -> Json<TargetGroupDataRequest> {
        Json(TargetGroupDataRequest {
            name: name.into(),
            description: None,
            color: None,
        })
    }

    async fn make(services: &warpgate_core::Services, name: &str) -> TargetGroupId {
        let admin = admin_as(services, RequestAuthorization::AdminToken).await;
        match ListApi.api_create_target_group(admin, request(name)).await {
            Ok(CreateTargetGroupResponse::Created(Json(group))) => group.id,
            _ => panic!("group not created"),
        }
    }

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::TargetGroupOutsidePrefix(p)) if p == "team-a/")
    }

    async fn listed(services: &warpgate_core::Services, auth: RequestAuthorization) -> Vec<String> {
        let admin = admin_as(services, auth).await;
        let Ok(GetTargetGroupsResponse::Ok(Json(groups))) =
            ListApi.api_list_target_groups(admin).await
        else {
            panic!("groups not listed");
        };
        groups.into_iter().map(|g| g.name).collect()
    }

    #[tokio::test]
    async fn a_limited_user_manages_only_target_groups_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc = || user_token_for("svc", UserId(Uuid::new_v4()));
        let inside = make(&services, "team-a/g").await;
        let outside = make(&services, "team-b/g").await;

        // Create: only a name inside the prefix.
        let limited = admin_as(&services, svc()).await;
        assert!(refused(
            &ListApi
                .api_create_target_group(limited, request("team-b/new"))
                .await
                .map(|_| ())
        ));
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            ListApi
                .api_create_target_group(limited, request("team-a/new"))
                .await,
            Ok(CreateTargetGroupResponse::Created(_))
        ));

        // Update: the current name and the new name must both be inside.
        for (id, name) in [
            (outside, "team-b/g"),
            (outside, "team-a/taken-over"),
            (inside, "team-b/moved"),
        ] {
            let limited = admin_as(&services, svc()).await;
            assert!(refused(
                &DetailApi
                    .api_update_target_group(limited, Path(id), request(name))
                    .await
                    .map(|_| ())
            ));
        }
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            DetailApi
                .api_update_target_group(limited, Path(inside), request("team-a/renamed"))
                .await,
            Ok(UpdateTargetGroupResponse::Ok(_))
        ));

        // Delete: only a group inside the prefix.
        let limited = admin_as(&services, svc()).await;
        assert!(refused(
            &DetailApi
                .api_delete_target_group(limited, Path(outside))
                .await
                .map(|_| ())
        ));
        assert!(
            TargetGroup::Entity::find_by_id(outside)
                .one(&db)
                .await
                .unwrap()
                .is_some()
        );
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            DetailApi
                .api_delete_target_group(limited, Path(inside))
                .await,
            Ok(DeleteTargetGroupResponse::Deleted)
        ));
        // A group that does not exist is a 404, not a refusal.
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            DetailApi
                .api_delete_target_group(limited, Path(TargetGroupId(Uuid::new_v4())))
                .await,
            Ok(DeleteTargetGroupResponse::NotFound)
        ));

        // Read: lists and single reads show only the prefix.
        assert_eq!(listed(&services, svc()).await, ["team-a/new"]);
        assert_eq!(
            listed(&services, RequestAuthorization::AdminToken).await,
            ["team-a/new", "team-b/g"]
        );
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            DetailApi.api_get_target_group(limited, Path(outside)).await,
            Ok(GetTargetGroupResponse::NotFound)
        ));
        let new_group = TargetGroup::Entity::find()
            .filter(TargetGroup::Column::Name.eq("team-a/new"))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            DetailApi
                .api_get_target_group(limited, Path(new_group.id))
                .await,
            Ok(GetTargetGroupResponse::Ok(_))
        ));

        // Not limited: the same calls go through.
        let other = admin_as(&services, user_token_for("other", UserId(Uuid::new_v4()))).await;
        assert!(matches!(
            DetailApi
                .api_delete_target_group(other, Path(outside))
                .await,
            Ok(DeleteTargetGroupResponse::Deleted)
        ));
    }

    #[tokio::test]
    async fn a_limited_client_lists_creates_finds_and_assigns_its_group() {
        use warpgate_common::TargetOptions;

        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        make(&services, "team-b/other").await;

        assert!(listed(&services, svc()).await.is_empty());
        let limited = admin_as(&services, svc()).await;
        let Ok(CreateTargetGroupResponse::Created(Json(created))) = ListApi
            .api_create_target_group(limited, request("team-a/vm-0123456789ab"))
            .await
        else {
            panic!("group not created");
        };
        assert_eq!(listed(&services, svc()).await, ["team-a/vm-0123456789ab"]);

        let options: TargetOptions =
            serde_json::from_value(serde_json::json!({"http": {"url": "http://h"}})).unwrap();
        let limited = admin_as(&services, svc()).await;
        let response = crate::api::targets::ListApi
            .api_create_target(
                limited,
                Json(warpgate_core::resources::targets::TargetDataRequest {
                    name: "vm".into(),
                    description: None,
                    options,
                    rate_limit_bytes_per_second: None,
                    group_id: Some(created.id),
                    ticket_max_duration_seconds: None,
                    ticket_requests_disabled: false,
                    ticket_require_approval: false,
                    require_approval: false,
                    ticket_max_uses: None,
                }),
            )
            .await
            .unwrap();
        let crate::api::targets::CreateTargetResponse::Created(Json(target)) = response else {
            panic!("target not created");
        };
        assert_eq!(target.group_id, Some(created.id));
    }
}
