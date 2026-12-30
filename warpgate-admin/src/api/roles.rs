use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{EntityTrait, ModelTrait, QueryFilter, QueryOrder};
use tracing::warn;
use warpgate_common::{
    AdminPermission, Role as RoleConfig, RoleId, Target as TargetConfig, User as UserConfig,
    WarpgateError,
};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::AccessChange;
use warpgate_core::resources::roles::{self as store, RoleDataRequest};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::{Role, Target, User};

use super::AdminContext;
use super::targets::maybe_redacted_target;
use crate::api::common::{
    audited, case_insensitive_search, limited_caller_target_ids, limited_sight,
    require_access_role_names, require_not_role_limited,
};

#[derive(ApiResponse)]
enum GetRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<RoleConfig>>),
}
#[derive(ApiResponse)]
enum CreateRoleResponse {
    #[oai(status = 201)]
    Created(Json<RoleConfig>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(path = "/roles", method = "get", operation_id = "get_roles")]
    async fn api_get_all_roles(
        &self,
        admin: AdminContext,
        search: Query<Option<String>>,
    ) -> Result<GetRolesResponse, WarpgateError> {
        // listing roles is allowed for any administrator; a limited one gets
        // the roles in its sight
        let db = &admin.services().db;

        let mut roles = Role::Entity::find().order_by_asc(Role::Column::Name);

        if let Some(ref search) = *search {
            roles = roles.filter(case_insensitive_search(search, [Role::Column::Name]));
        }

        let mut roles = roles.all(db).await?;
        if let Some(sight) = limited_sight(&admin).await? {
            roles.retain(|role| sight.sees_role(role.id));
        }

        Ok(GetRolesResponse::Ok(Json(
            roles.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(path = "/roles", method = "post", operation_id = "create_role")]
    async fn api_create_role(
        &self,
        admin: AdminContext,
        body: Json<RoleDataRequest>,
    ) -> Result<CreateRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesCreate)?;
        require_access_role_names(&admin, "create access role", &[&body.name]).await?;
        if body.is_default == Some(true) {
            require_not_role_limited(&admin, "make an access role a default role").await?;
        }

        match store::create(&admin.services().db, Actor::Admin, &body).await {
            Ok(role) => Ok(CreateRoleResponse::Created(Json(
                audited(&admin, role).await.into(),
            ))),
            Err(ResourceError::EmptyName) => Ok(CreateRoleResponse::BadRequest(invalid_field(
                "name",
                "role name is empty",
            ))),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(ApiResponse)]
enum GetRoleResponse {
    #[oai(status = 200)]
    Ok(Json<RoleConfig>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum UpdateRoleResponse {
    #[oai(status = 200)]
    Ok(Json<RoleConfig>),
    #[oai(status = 400)]
    BadRequest,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
pub(crate) enum GetRoleTargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetConfig>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetRoleUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserConfig>>),
    #[oai(status = 404)]
    NotFound,
}

/// The role `id`, unless it is out of the sight of a caller limited by
/// `http.access_role_name_prefixes`.
async fn role_seen(admin: &AdminContext, id: RoleId) -> Result<Option<Role::Model>, WarpgateError> {
    let role = Role::Entity::find_by_id(id)
        .one(&admin.services().db)
        .await?;
    Ok(match limited_sight(admin).await? {
        Some(sight) => role.filter(|role| sight.sees_role(role.id)),
        None => role,
    })
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(path = "/role/:id", method = "get", operation_id = "get_role")]
    async fn api_get_role(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<GetRoleResponse, WarpgateError> {
        Ok(match role_seen(&admin, id.0).await? {
            Some(role) => GetRoleResponse::Ok(Json(role.into())),
            None => GetRoleResponse::NotFound,
        })
    }

    #[oai(
        path = "/role/:id/release",
        method = "post",
        operation_id = "release_role"
    )]
    async fn api_release_role(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<GetRoleResponse, WarpgateError> {
        super::gitops::release_managed::<Role::Entity>(&admin, id.0).await?;
        self.api_get_role(admin, id).await
    }

    #[oai(path = "/role/:id", method = "put", operation_id = "update_role")]
    async fn api_update_role(
        &self,
        admin: AdminContext,
        body: Json<RoleDataRequest>,
        id: Path<RoleId>,
    ) -> Result<UpdateRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesEdit)?;

        let Some(role) = Role::Entity::find_by_id(id.0)
            .one(&admin.services().db)
            .await?
        else {
            return Ok(UpdateRoleResponse::NotFound);
        };
        require_access_role_names(&admin, "edit access role", &[&role.name, &body.name]).await?;
        if body
            .is_default
            .is_some_and(|wanted| wanted != role.is_default)
        {
            require_not_role_limited(&admin, "change whether an access role is a default role")
                .await?;
        }

        match store::update(&admin.services().db, Actor::Admin, id.0, &body).await {
            Ok(role) => Ok(UpdateRoleResponse::Ok(Json(
                audited(&admin, role).await.into(),
            ))),
            Err(ResourceError::EmptyName) => {
                warn!("Rejecting request: role name is empty");
                Ok(UpdateRoleResponse::BadRequest)
            }
            Err(ResourceError::NotFound) => Ok(UpdateRoleResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(UpdateRoleResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(path = "/role/:id", method = "delete", operation_id = "delete_role")]
    async fn api_delete_role(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<DeleteRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesDelete)?;

        let Some(role) = Role::Entity::find_by_id(id.0)
            .one(&admin.services().db)
            .await?
        else {
            return Ok(DeleteRoleResponse::NotFound);
        };
        require_access_role_names(&admin, "delete access role", &[&role.name]).await?;

        match store::delete(&admin.services().db, Actor::Admin, id.0).await {
            Ok(role) => {
                admin
                    .services()
                    .close_sessions_no_longer_authorised(AccessChange::All)
                    .await;
                audited(&admin, role).await;
                Ok(DeleteRoleResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteRoleResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteRoleResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/role/:id/targets",
        method = "get",
        operation_id = "get_role_targets"
    )]
    pub(crate) async fn api_get_role_targets(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<GetRoleTargetsResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(role) = Role::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetRoleTargetsResponse::NotFound);
        };

        let mut targets = role.find_related(Target::Entity).all(db).await?;
        if let Some(own) = limited_caller_target_ids(&admin).await? {
            targets.retain(|target| own.contains(&target.id));
        }

        Ok(GetRoleTargetsResponse::Ok(Json(
            targets
                .into_iter()
                .map(|t| maybe_redacted_target(&admin, t))
                .collect::<Result<Vec<_>, _>>()?,
        )))
    }

    #[oai(
        path = "/role/:id/users",
        method = "get",
        operation_id = "get_role_users"
    )]
    async fn api_get_role_users(
        &self,
        admin: AdminContext,
        id: Path<RoleId>,
    ) -> Result<GetRoleUsersResponse, WarpgateError> {
        let db = &admin.services().db;

        // Everybody who holds a role in sight is in sight too.
        let Some(role) = role_seen(&admin, id.0).await? else {
            return Ok(GetRoleUsersResponse::NotFound);
        };

        let users = role.find_related(User::Entity).all(db).await?;

        Ok(GetRoleUsersResponse::Ok(Json(
            users
                .into_iter()
                .map(TryInto::try_into)
                .collect::<Result<Vec<_>, WarpgateError>>()?,
        )))
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::EntityTrait;
    use uuid::Uuid;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, insert_role, services, setup_db, user_token};

    fn data(name: &str) -> Json<RoleDataRequest> {
        Json(RoleDataRequest {
            name: name.into(),
            description: None,
            is_default: None,
        })
    }

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::AccessRoleOutsidePrefix(_)))
    }

    async fn exists(db: &sea_orm::DatabaseConnection, id: RoleId) -> bool {
        Role::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn a_limited_user_creates_only_roles_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let limited = admin_as(&services, user_token("svc")).await;

        assert!(refused(
            &ListApi.api_create_role(limited, data("team-b/ops")).await
        ));
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &ListApi.api_create_role(limited, data("Team-a/ops")).await
        ));
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            ListApi
                .api_create_role(limited, data("team-a/ops"))
                .await
                .is_ok()
        );
        assert_eq!(Role::Entity::find().all(&db).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_limited_user_edits_a_role_only_while_old_and_new_names_are_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let inside = insert_role(&db, "team-a/ops").await;
        let outside = insert_role(&db, "team-b/ops").await;

        let api = DetailApi;
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &api.api_update_role(limited, data("team-a/x"), Path(outside.id))
                .await
        ));
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &api.api_update_role(limited, data("team-b/x"), Path(inside.id))
                .await
        ));
        let stored = Role::Entity::find_by_id(inside.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.name, "team-a/ops");
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            api.api_update_role(limited, data("team-a/renamed"), Path(inside.id))
                .await
                .is_ok()
        );
        // A role that does not exist keeps answering 404.
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(matches!(
            api.api_update_role(limited, data("team-b/x"), Path(RoleId(Uuid::new_v4())))
                .await,
            Ok(UpdateRoleResponse::NotFound)
        ));
    }

    #[tokio::test]
    async fn a_limited_user_deletes_only_roles_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let inside = insert_role(&db, "team-a/ops").await;
        let outside = insert_role(&db, "team-b/ops").await;

        let api = DetailApi;
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(refused(
            &api.api_delete_role(limited, Path(outside.id)).await
        ));
        assert!(exists(&db, outside.id).await);
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(api.api_delete_role(limited, Path(inside.id)).await.is_ok());
        assert!(!exists(&db, inside.id).await);
    }

    #[tokio::test]
    async fn the_admin_token_and_unlisted_users_are_not_limited() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let role = insert_role(&db, "team-b/ops").await;

        for auth in [RequestAuthorization::AdminToken, user_token("someone-else")] {
            let admin = admin_as(&services, auth).await;
            assert!(
                DetailApi
                    .api_update_role(admin, data("team-b/ops2"), Path(role.id))
                    .await
                    .is_ok()
            );
        }
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            ListApi
                .api_create_role(admin, data("anything"))
                .await
                .is_ok()
        );
        let admin = admin_as(&services, user_token("someone-else")).await;
        assert!(
            DetailApi
                .api_delete_role(admin, Path(role.id))
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod target_owner_tests {
    use sea_orm::ActiveModelTrait;
    use sea_orm::ActiveValue::Set;
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::TargetRoleAssignment;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_role, insert_target, services, setup_db, user_token_for,
    };

    #[tokio::test]
    async fn a_limited_user_lists_only_its_own_targets_of_a_role() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let role = insert_role(&db, "team-a/ops").await;
        let own = insert_target(&db, "own").await;
        let foreign = insert_target(&db, "foreign").await;
        Target::ActiveModel {
            id: Set(own.id),
            creator_user_id: Set(Some(svc_id)),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        for target in [&own, &foreign] {
            TargetRoleAssignment::ActiveModel {
                target_id: Set(target.id),
                role_id: Set(role.id),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        let names = |auth| {
            let services = &services;
            let role = role.id;
            async move {
                let Ok(GetRoleTargetsResponse::Ok(Json(targets))) = DetailApi
                    .api_get_role_targets(admin_as(services, auth).await, Path(role))
                    .await
                else {
                    panic!("role targets not listed");
                };
                let mut names: Vec<String> = targets.into_iter().map(|t| t.name).collect();
                names.sort();
                names
            }
        };
        assert_eq!(names(user_token_for("svc", svc_id)).await, ["own"]);
        assert_eq!(
            names(RequestAuthorization::AdminToken).await,
            ["foreign", "own"]
        );
        assert_eq!(
            names(user_token_for("other", UserId(Uuid::new_v4()))).await,
            ["foreign", "own"]
        );
    }
}

#[cfg(test)]
mod default_role_tests {
    use sea_orm::EntityTrait;
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, insert_role, services, setup_db, user_token};

    fn data(name: &str, is_default: Option<bool>) -> Json<RoleDataRequest> {
        Json(RoleDataRequest {
            name: name.into(),
            description: None,
            is_default,
        })
    }

    fn limited_action<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::AccessRolePrefixLimited))
    }

    #[tokio::test]
    async fn a_limited_user_cannot_set_or_change_the_default_flag() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let plain = insert_role(&db, "team-a/plain").await;

        let limited = admin_as(&services, user_token("svc")).await;
        assert!(limited_action(
            &ListApi
                .api_create_role(limited, data("team-a/new", Some(true)))
                .await
        ));
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(
            ListApi
                .api_create_role(limited, data("team-a/new", Some(false)))
                .await
                .is_ok()
        );
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(limited_action(
            &DetailApi
                .api_update_role(limited, data("team-a/plain", Some(true)), Path(plain.id))
                .await
        ));
        // Leaving the flag alone, or sending its current value, is not a change.
        for flag in [None, Some(false)] {
            let limited = admin_as(&services, user_token("svc")).await;
            assert!(
                DetailApi
                    .api_update_role(limited, data("team-a/plain", flag), Path(plain.id))
                    .await
                    .is_ok()
            );
        }
        let stored = Role::Entity::find_by_id(plain.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.is_default);

        // Unlimited callers may set it.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            DetailApi
                .api_update_role(admin, data("team-a/plain", Some(true)), Path(plain.id))
                .await
                .is_ok()
        );
        // Once it is a default role, a limited user cannot turn it off.
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(limited_action(
            &DetailApi
                .api_update_role(limited, data("team-a/plain", Some(false)), Path(plain.id))
                .await
        ));
    }
}
