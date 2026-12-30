use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use tracing::warn;
use warpgate_common::{
    AdminPermission, HostBindingConflict, Role as RoleConfig, RoleId, StoredSecrets,
    Target as TargetConfig, TargetGroupId, TargetId, TargetOptions, WarpgateError,
    host_binding_conflict,
};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::AccessChange;
use warpgate_core::resources::targets::{self as store, TargetDataRequest};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::Target::fuzzy_filter_targets;
use warpgate_db_entities::{KnownHost, Role, Target, TargetGroup};

use super::AdminContext;
use crate::api::common::{
    audited, caller_prefix, limited_caller_target_ids, limited_caller_target_names,
    require_access_role_names, require_jump_host_owned, require_target_group_id,
    require_target_owned, target_hidden_from_caller,
};
use crate::api::target_limits::require_limited_target_options;

/// Why an HTTP target's `unix_socket` cannot be served by this Warpgate, if
/// it cannot.
async fn unix_socket_refusal(admin: &AdminContext, options: &TargetOptions) -> Option<String> {
    let TargetOptions::Http(options) = options else {
        return None;
    };
    options.unix_socket.as_ref()?;
    let loopback = admin
        .services()
        .config
        .lock()
        .await
        .store
        .http
        .plain_http_on_loopback;
    options.check_unix_socket(loopback).err()
}

/// Why an HTTP target's `external_host` binding is refused, if it is: it is
/// on the control-plane host (at any port), or another target's binding
/// shares its hostname (at any port), compared ASCII case-insensitively
/// ([`host_binding_conflict`]). `id` is the target being updated, left out of
/// the comparison; `None` on create. The log names the other target; the answer
/// to a caller limited by `http.access_role_name_prefixes` does only when that
/// target is its own.
async fn host_binding_refusal(
    admin: &AdminContext,
    options: &TargetOptions,
    id: Option<TargetId>,
) -> Result<Option<String>, WarpgateError> {
    let services = admin.services();
    let control_plane = services.config.lock().await.control_plane_host();
    let Some(conflict) =
        binding_refusal_in(&services.db, control_plane.as_deref(), options, id).await?
    else {
        return Ok(None);
    };
    warn!("Rejecting request: {conflict}");
    if let HostBindingConflict::Shared { hostname, other } = &conflict
        && limited_caller_target_names(admin)
            .await?
            .is_some_and(|own| !own.contains(other))
    {
        return Ok(Some(format!(
            "the hostname `{hostname}` is already bound to another target; a hostname can be bound to one target only, whatever the port"
        )));
    }
    Ok(Some(conflict.to_string()))
}

/// [`host_binding_refusal`] against the targets stored in `db` and the
/// control-plane host `control_plane`.
async fn binding_refusal_in(
    db: &sea_orm::DatabaseConnection,
    control_plane: Option<&str>,
    options: &TargetOptions,
    id: Option<TargetId>,
) -> Result<Option<HostBindingConflict>, WarpgateError> {
    let Some(binding) = options.external_host().filter(|host| !host.is_empty()) else {
        return Ok(None);
    };
    let others: Vec<(String, String)> = Target::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .filter(|other| Some(other.id) != id)
        .filter_map(|other| {
            let host = other
                .options
                .pointer("/http/external_host")
                .and_then(|value| value.as_str())
                .filter(|value| !value.is_empty())?
                .to_owned();
            Some((other.name, host))
        })
        .collect();
    Ok(host_binding_conflict(
        binding,
        control_plane,
        others
            .iter()
            .map(|(name, host)| (name.as_str(), host.as_str())),
    ))
}

pub fn maybe_redacted_target(
    admin: &AdminContext,
    model: Target::Model,
) -> Result<TargetConfig, WarpgateError> {
    let mut target: TargetConfig = model.try_into()?;
    if !admin.has_permission(AdminPermission::TargetsEdit) {
        target.redact();
    }
    Ok(target)
}

#[derive(ApiResponse)]
enum GetTargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetConfig>>),
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
pub(crate) enum CreateTargetResponse {
    #[oai(status = 201)]
    Created(Json<TargetConfig>),

    #[oai(status = 400)]
    BadRequest(Json<String>),

    #[oai(status = 409)]
    Conflict(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(path = "/targets", method = "get", operation_id = "get_targets")]
    async fn api_get_all_targets(
        &self,
        admin: AdminContext,
        search: Query<Option<String>>,
        group_id: Query<Option<TargetGroupId>>,
    ) -> Result<GetTargetsResponse, WarpgateError> {
        let db = &admin.services().db;

        let groups: Vec<TargetGroup::Model> = TargetGroup::Entity::find().all(db).await?;

        let mut targets = Target::Entity::find().order_by_asc(Target::Column::Name);
        if let Some(group_id) = *group_id {
            targets = targets.filter(Target::Column::GroupId.eq(group_id));
        }

        let mut all_targets = targets.all(db).await.map_err(WarpgateError::from)?;
        if let Some(own) = limited_caller_target_ids(&admin).await? {
            all_targets.retain(|target| own.contains(&target.id));
        }

        let targets =
            fuzzy_filter_targets(&all_targets, &groups, search.as_deref().unwrap_or_default());

        let targets = targets
            .into_iter()
            .map(|t| maybe_redacted_target(&admin, t.clone()))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(GetTargetsResponse::Ok(Json(targets)))
    }

    #[oai(path = "/targets", method = "post", operation_id = "create_target")]
    pub(crate) async fn api_create_target(
        &self,
        admin: AdminContext,
        body: Json<TargetDataRequest>,
    ) -> Result<CreateTargetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsCreate)?;
        require_target_group_id(&admin, "create target", body.group_id).await?;
        require_jump_host_owned(&admin, "create target", &body.options).await?;
        require_limited_target_options(&admin, "create target", None, &body.options).await?;

        if let Some(reason) = unix_socket_refusal(&admin, &body.options).await {
            return Ok(CreateTargetResponse::BadRequest(invalid_field(
                "unix_socket",
                &reason,
            )));
        }
        if let Some(reason) = host_binding_refusal(&admin, &body.options, None).await? {
            return Ok(CreateTargetResponse::Conflict(Json(reason)));
        }

        let creator = admin.auth.as_full_user().map(|user| user.user_id());
        match store::create_for(&admin.services().db, Actor::Admin, &body, creator).await {
            Ok(target) => Ok(CreateTargetResponse::Created(Json(maybe_redacted_target(
                &admin,
                audited(&admin, target).await,
            )?))),
            Err(ResourceError::EmptyName) => Ok(CreateTargetResponse::BadRequest(invalid_field(
                "name",
                "target name is empty",
            ))),
            Err(err @ ResourceError::ReservedHeader) => Ok(CreateTargetResponse::BadRequest(
                invalid_field("headers", &err.to_string()),
            )),
            Err(err @ ResourceError::PublicSingleWebsocket) => {
                Ok(CreateTargetResponse::BadRequest(invalid_field(
                    "single_websocket",
                    &err.to_string(),
                )))
            }
            Err(ResourceError::InvalidPathEntry(refusal)) => Ok(CreateTargetResponse::BadRequest(
                invalid_field(refusal.option, &refusal.to_string()),
            )),
            Err(err @ ResourceError::InvalidSignOutReturn(_)) => {
                Ok(CreateTargetResponse::BadRequest(invalid_field(
                    "sign_out_return",
                    &err.to_string(),
                )))
            }
            Err(err) => Err(err.into()),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetTargetResponse {
    #[oai(status = 200)]
    Ok(Json<TargetConfig>),
    #[oai(status = 404)]
    NotFound,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
pub(crate) enum UpdateTargetResponse {
    #[oai(status = 200)]
    Ok(Json<TargetConfig>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
pub(crate) enum DeleteTargetResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 409)]
    Conflict(Json<String>),

    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum TargetKnownSshHostKeysResponse {
    #[oai(status = 200)]
    Found(Json<Vec<KnownHost::Model>>),

    #[oai(status = 400)]
    InvalidType,

    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(path = "/targets/:id", method = "get", operation_id = "get_target")]
    async fn api_get_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<GetTargetResponse, WarpgateError> {
        let db = &admin.services().db;

        if target_hidden_from_caller(&admin, id.0).await? {
            return Ok(GetTargetResponse::NotFound);
        }
        let Some(target) = Target::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetTargetResponse::NotFound);
        };

        Ok(GetTargetResponse::Ok(Json(maybe_redacted_target(
            &admin, target,
        )?)))
    }

    #[oai(
        path = "/targets/:id/release",
        method = "post",
        operation_id = "release_target"
    )]
    async fn api_release_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<GetTargetResponse, WarpgateError> {
        super::gitops::release_managed::<Target::Entity>(&admin, id.0).await?;
        self.api_get_target(admin, id).await
    }

    #[oai(path = "/targets/:id", method = "put", operation_id = "update_target")]
    pub(crate) async fn api_update_target(
        &self,
        admin: AdminContext,
        body: Json<TargetDataRequest>,
        id: Path<TargetId>,
    ) -> Result<UpdateTargetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        require_target_owned(&admin, "update target", id.0).await?;
        require_target_group_id(&admin, "update target", body.group_id).await?;
        require_jump_host_owned(&admin, "update target", &body.options).await?;
        require_limited_target_options(&admin, "update target", Some(id.0), &body.options).await?;

        if let Some(reason) = unix_socket_refusal(&admin, &body.options).await {
            warn!("Rejecting request: {reason}");
            return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                "unix_socket",
                &reason,
            )));
        }
        let services = admin.services();
        if let Some(reason) = host_binding_refusal(&admin, &body.options, Some(*id)).await? {
            return Ok(UpdateTargetResponse::Conflict(Json(reason)));
        }
        let updated = if caller_prefix(&admin).await.is_some() {
            store::update_limited(&services.db, Actor::Admin, id.0, &body).await
        } else {
            store::update(&services.db, Actor::Admin, id.0, &body).await
        };
        let target = match updated {
            Ok(target) => audited(&admin, target).await,
            Err(ResourceError::EmptyName) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "name",
                    "target name is empty",
                )));
            }
            Err(err @ ResourceError::ReservedHeader) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "headers",
                    &err.to_string(),
                )));
            }
            Err(err @ ResourceError::PublicSingleWebsocket) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "single_websocket",
                    &err.to_string(),
                )));
            }
            Err(ResourceError::InvalidPathEntry(refusal)) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    refusal.option,
                    &refusal.to_string(),
                )));
            }
            Err(err @ ResourceError::InvalidSignOutReturn(_)) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "sign_out_return",
                    &err.to_string(),
                )));
            }
            Err(err @ ResourceError::ProtocolChange) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "options",
                    &err.to_string(),
                )));
            }
            Err(ResourceError::NotFound) => return Ok(UpdateTargetResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                return Ok(UpdateTargetResponse::Conflict(Json(err.to_string())));
            }
            Err(err) => return Err(err.into()),
        };

        // The options may no longer allow what is running: the target is not
        // public any more, needs approval, or moved to another host.
        services
            .close_sessions_no_longer_authorised(AccessChange::Target(id.0))
            .await;

        warpgate_core::rate_limiting::apply_new_rate_limits(
            &services.rate_limiter_registry,
            &services.state,
        )
        .await?;

        Ok(UpdateTargetResponse::Ok(Json(
            target.try_into().map_err(WarpgateError::from)?,
        )))
    }

    #[oai(
        path = "/targets/:id",
        method = "delete",
        operation_id = "delete_target"
    )]
    pub(crate) async fn api_delete_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<DeleteTargetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsDelete)?;
        require_target_owned(&admin, "delete target", id.0).await?;

        let services = admin.services();
        match store::delete(&services.db, Actor::Admin, id.0).await {
            Ok((target, admitted)) => {
                // Before the step that can fail: it also ends the live requests
                // to the target.
                services
                    .close_sessions_no_longer_authorised(AccessChange::Target(id.0))
                    .await;
                audited(&admin, target).await;
                services.close_admitted_sessions(admitted).await?;
                Ok(DeleteTargetResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteTargetResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteTargetResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/targets/:id/known-ssh-host-keys",
        method = "get",
        operation_id = "get_ssh_target_known_ssh_host_keys"
    )]
    async fn get_ssh_target_known_ssh_host_keys(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<TargetKnownSshHostKeysResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;

        let db = &admin.services().db;

        if target_hidden_from_caller(&admin, id.0).await? {
            return Ok(TargetKnownSshHostKeysResponse::NotFound);
        }
        let Some(target) = Target::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(TargetKnownSshHostKeysResponse::NotFound);
        };

        let target: TargetConfig = target.try_into()?;

        let TargetOptions::Ssh(options) = target.options else {
            warn!("Rejecting request: known SSH host keys are only kept for SSH targets");
            return Ok(TargetKnownSshHostKeysResponse::InvalidType);
        };

        let known_hosts = KnownHost::Entity::at(db, &options.host, options.port).await?;

        Ok(TargetKnownSshHostKeysResponse::Found(Json(known_hosts)))
    }
}

#[derive(ApiResponse)]
pub(crate) enum GetTargetRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<RoleConfig>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
pub(crate) enum AddTargetRoleResponse {
    #[oai(status = 201)]
    Created,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
pub(crate) enum DeleteTargetRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

pub struct RolesApi;

/// Loads the role and holds a caller limited to a role-name prefix to it. A
/// role that does not exist is left to the store, which answers as before.
async fn require_target_role_allowed(
    admin: &AdminContext,
    action: &str,
    role_id: RoleId,
) -> Result<(), WarpgateError> {
    let Some(role) = Role::Entity::find_by_id(role_id)
        .one(&admin.services().db)
        .await?
    else {
        return Ok(());
    };
    require_access_role_names(admin, action, &[&role.name]).await
}

#[OpenApi]
impl RolesApi {
    #[oai(
        path = "/targets/:id/roles",
        method = "get",
        operation_id = "get_target_roles"
    )]
    pub(crate) async fn api_get_target_roles(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<GetTargetRolesResponse, WarpgateError> {
        let db = &admin.services().db;

        if target_hidden_from_caller(&admin, id.0).await? {
            return Ok(GetTargetRolesResponse::NotFound);
        }
        let Some((_, roles)) = Target::Entity::find_by_id(*id)
            .find_with_related(Role::Entity)
            .all(db)
            .await
            .map(|x| x.into_iter().next())
            .map_err(WarpgateError::from)?
        else {
            return Ok(GetTargetRolesResponse::NotFound);
        };

        Ok(GetTargetRolesResponse::Ok(Json(
            roles.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/targets/:id/roles/:role_id",
        method = "post",
        operation_id = "add_target_role"
    )]
    pub(crate) async fn api_add_target_role(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
        role_id: Path<RoleId>,
    ) -> Result<AddTargetRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;
        require_target_owned(&admin, "add access role to target", id.0).await?;
        require_target_role_allowed(&admin, "add access role to target", role_id.0).await?;

        match store::add_role(&admin.services().db, Actor::Admin, id.0, role_id.0).await {
            Ok(change) => {
                change.audit(admin.changed_by());
                Ok(AddTargetRoleResponse::Created)
            }
            Err(err @ (ResourceError::RoleAlreadyAssigned | ResourceError::OwnedBy(_))) => {
                Ok(AddTargetRoleResponse::Conflict(Json(err.to_string())))
            }
            Err(ResourceError::NotFound) => Ok(AddTargetRoleResponse::NotFound),
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/targets/:id/roles/:role_id",
        method = "delete",
        operation_id = "delete_target_role"
    )]
    pub(crate) async fn api_delete_target_role(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
        role_id: Path<RoleId>,
    ) -> Result<DeleteTargetRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;
        require_target_owned(&admin, "remove access role from target", id.0).await?;
        require_target_role_allowed(&admin, "remove access role from target", role_id.0).await?;

        match store::remove_role(&admin.services().db, Actor::Admin, id.0, role_id.0).await {
            Ok(change) => {
                change.audit(admin.changed_by());
                admin
                    .services()
                    .close_sessions_no_longer_authorised(AccessChange::Target(id.0))
                    .await;
                Ok(DeleteTargetRoleResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteTargetRoleResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteTargetRoleResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod host_binding_tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, DatabaseConnection, IntoActiveModel};
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, insert_target, services, setup_db};

    const CONTROL_PLANE: Option<&str> = Some("warp.example.com");

    async fn bound_target(db: &DatabaseConnection, name: &str, external_host: &str) -> TargetId {
        let mut target = insert_target(db, name).await.into_active_model();
        target.options = Set(serde_json::to_value(http_options(external_host)).unwrap());
        target.update(db).await.unwrap().id
    }

    fn http_options(external_host: &str) -> TargetOptions {
        serde_json::from_value(serde_json::json!({
            "http": {"url": "http://h", "external_host": external_host}
        }))
        .unwrap()
    }

    fn request(name: &str, external_host: &str) -> Json<TargetDataRequest> {
        Json(TargetDataRequest {
            name: name.into(),
            description: None,
            options: http_options(external_host),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        })
    }

    /// The create and update routes answer 409 to a binding on Warpgate's own
    /// host or on another target's hostname, and store nothing.
    #[tokio::test]
    async fn create_and_update_refuse_a_clashing_host_binding() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        services.config.lock().await.store.external_host = CONTROL_PLANE.map(Into::into);
        let admin = || admin_as(&services, RequestAuthorization::AdminToken);
        let own = bound_target(&db, "own", "vm.example.com:3000").await;
        bound_target(&db, "other", "other.example.com").await;

        for binding in ["WARP.example.com:8443", "other.example.com:8080"] {
            let created = ListApi
                .api_create_target(admin().await, request("new", binding))
                .await
                .unwrap();
            assert!(
                matches!(created, CreateTargetResponse::Conflict(_)),
                "create on {binding}"
            );
            let updated = DetailApi
                .api_update_target(admin().await, request("own", binding), Path(own))
                .await
                .unwrap();
            assert!(
                matches!(updated, UpdateTargetResponse::Conflict(_)),
                "update to {binding}"
            );
        }
        let stored = Target::Entity::find().all(&db).await.unwrap();
        assert!(stored.iter().all(|target| target.name != "new"));
        let kept = stored.iter().find(|target| target.id == own).unwrap();
        assert_eq!(kept.options["http"]["external_host"], "vm.example.com:3000");

        let created = ListApi
            .api_create_target(admin().await, request("new", "new.example.com"))
            .await
            .unwrap();
        assert!(matches!(created, CreateTargetResponse::Created(_)));
    }

    /// An update is checked against every OTHER target: a target keeping
    /// (or re-casing, or changing the port of) its own hostname passes.
    #[tokio::test]
    async fn an_update_keeping_its_own_hostname_passes() {
        let db = setup_db().await;
        let own = bound_target(&db, "own", "vm.example.com:3000").await;
        bound_target(&db, "other", "other.example.com").await;
        for binding in [
            "vm.example.com:3000",
            "VM.example.com:8080",
            "vm.example.com",
        ] {
            assert_eq!(
                binding_refusal_in(&db, CONTROL_PLANE, &http_options(binding), Some(own))
                    .await
                    .unwrap(),
                None,
                "{binding}"
            );
        }
        // The same binding on create is another target's: refused.
        assert!(
            binding_refusal_in(
                &db,
                CONTROL_PLANE,
                &http_options("vm.example.com:3000"),
                None
            )
            .await
            .unwrap()
            .is_some()
        );
    }

    #[tokio::test]
    async fn an_update_to_the_control_plane_host_is_refused() {
        let db = setup_db().await;
        let own = bound_target(&db, "own", "vm.example.com:3000").await;
        for binding in ["warp.example.com", "WARP.example.com:8443"] {
            let refusal = binding_refusal_in(&db, CONTROL_PLANE, &http_options(binding), Some(own))
                .await
                .unwrap();
            assert!(
                matches!(refusal, Some(HostBindingConflict::ControlPlane { .. })),
                "{binding}: {refusal:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_update_to_another_targets_hostname_is_refused() {
        let db = setup_db().await;
        let own = bound_target(&db, "own", "vm.example.com:3000").await;
        bound_target(&db, "other", "other.example.com:3000").await;
        for binding in ["other.example.com:3000", "OTHER.example.com:8080"] {
            let refusal = binding_refusal_in(&db, CONTROL_PLANE, &http_options(binding), Some(own))
                .await
                .unwrap();
            assert!(
                matches!(&refusal, Some(HostBindingConflict::Shared { other, .. }) if other == "other"),
                "{binding}: {refusal:?}"
            );
        }
    }
}

#[cfg(test)]
mod role_prefix_tests {
    use sea_orm::ActiveModelTrait as _;
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::TargetRoleAssignment;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_role, insert_target, services, setup_db, user_token, user_token_for,
    };

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::AccessRoleOutsidePrefix(_)))
    }

    async fn linked(db: &sea_orm::DatabaseConnection, target: TargetId, role: RoleId) -> bool {
        TargetRoleAssignment::Entity::find_by_id((target, role))
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn a_limited_user_adds_and_removes_only_roles_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let target = insert_target(&db, "web").await;
        // The limited user created the target: only the role is in question.
        let svc_id = UserId(Uuid::new_v4());
        Target::ActiveModel {
            id: sea_orm::ActiveValue::Set(target.id),
            creator_user_id: sea_orm::ActiveValue::Set(Some(svc_id)),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        let inside = insert_role(&db, "team-a/ops").await;
        let outside = insert_role(&db, "team-b/ops").await;
        let api = RolesApi;

        let limited = admin_as(&services, user_token_for("svc", svc_id)).await;
        assert!(refused(
            &api.api_add_target_role(limited, Path(target.id), Path(outside.id))
                .await
        ));
        assert!(!linked(&db, target.id, outside.id).await);
        let limited = admin_as(&services, user_token_for("svc", svc_id)).await;
        assert!(
            api.api_add_target_role(limited, Path(target.id), Path(inside.id))
                .await
                .is_ok()
        );
        assert!(linked(&db, target.id, inside.id).await);

        // The unlimited admin token links the outside role; the limited user cannot unlink it.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            api.api_add_target_role(admin, Path(target.id), Path(outside.id))
                .await
                .is_ok()
        );
        let limited = admin_as(&services, user_token_for("svc", svc_id)).await;
        assert!(refused(
            &api.api_delete_target_role(limited, Path(target.id), Path(outside.id))
                .await
        ));
        assert!(linked(&db, target.id, outside.id).await);
        let limited = admin_as(&services, user_token_for("svc", svc_id)).await;
        assert!(
            api.api_delete_target_role(limited, Path(target.id), Path(inside.id))
                .await
                .is_ok()
        );
        assert!(!linked(&db, target.id, inside.id).await);
        let other = admin_as(&services, user_token("someone-else")).await;
        assert!(
            api.api_delete_target_role(other, Path(target.id), Path(outside.id))
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod target_owner_tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_db_entities::TargetRoleAssignment;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_role, insert_ssh_key, insert_target, services, setup_db, user_token_for,
    };

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::TargetNotOwned))
    }

    fn request(name: &str) -> Json<TargetDataRequest> {
        Json(TargetDataRequest {
            name: name.into(),
            description: None,
            options: http_options(""),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        })
    }

    fn http_options(external_host: &str) -> TargetOptions {
        serde_json::from_value(serde_json::json!({
            "http": {"url": "http://h", "external_host": external_host}
        }))
        .unwrap()
    }

    async fn creator_of(db: &sea_orm::DatabaseConnection, id: TargetId) -> Option<UserId> {
        Target::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .creator_user_id
    }

    async fn exists(db: &sea_orm::DatabaseConnection, id: TargetId) -> bool {
        Target::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    async fn linked(db: &sea_orm::DatabaseConnection, target: TargetId, role: RoleId) -> bool {
        TargetRoleAssignment::Entity::find_by_id((target, role))
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    fn created_id(response: &CreateTargetResponse) -> TargetId {
        match response {
            CreateTargetResponse::Created(json) => json.id,
            _ => panic!("target not created"),
        }
    }

    /// A limited caller's target connects through a jump host only if the
    /// caller created that one too.
    #[tokio::test]
    async fn a_limited_user_names_only_its_own_targets_as_jump_host() {
        let db = setup_db().await;
        insert_ssh_key(&db, "default", true).await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || admin_as(&services, user_token_for("svc", svc_id));
        let admin = || admin_as(&services, RequestAuthorization::AdminToken);
        let through = |name: &str, jump_host: Option<TargetId>| {
            let mut body = request(name);
            body.options = serde_json::from_value(serde_json::json!({
                "ssh": {"host": "h", "username": "root", "jump_host": jump_host}
            }))
            .unwrap();
            body
        };

        let own_jump = created_id(
            &ListApi
                .api_create_target(svc().await, through("own-jump", None))
                .await
                .unwrap(),
        );
        let foreign_jump = created_id(
            &ListApi
                .api_create_target(admin().await, through("foreign-jump", None))
                .await
                .unwrap(),
        );
        let vm = created_id(
            &ListApi
                .api_create_target(svc().await, through("vm", Some(own_jump)))
                .await
                .unwrap(),
        );

        for jump_host in [foreign_jump, TargetId(Uuid::new_v4())] {
            assert!(refused(
                &ListApi
                    .api_create_target(svc().await, through("new", Some(jump_host)))
                    .await
            ));
            assert!(refused(
                &DetailApi
                    .api_update_target(svc().await, through("vm", Some(jump_host)), Path(vm))
                    .await
            ));
        }
        let stored = Target::Entity::find().all(&db).await.unwrap();
        assert_eq!(stored.len(), 3);
        let stored_vm = stored.iter().find(|target| target.id == vm).unwrap();
        assert_eq!(
            stored_vm.options["ssh"]["jump_host"],
            serde_json::json!(own_jump)
        );

        // Dropping the jump host needs nothing, and a caller that is not
        // limited names any.
        for (caller, jump_host) in [(svc().await, None), (admin().await, Some(foreign_jump))] {
            assert!(matches!(
                DetailApi
                    .api_update_target(caller, through("vm", jump_host), Path(vm))
                    .await,
                Ok(UpdateTargetResponse::Ok(_))
            ));
        }
    }

    /// Create and update both answer 400 with the name of the option that holds
    /// a path no request could match.
    #[tokio::test]
    async fn a_bad_path_entry_is_a_bad_request_on_create_and_update() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let admin = || admin_as(&services, user_token_for("root", UserId(Uuid::new_v4())));
        let target = created_id(
            &ListApi
                .api_create_target(admin().await, request("desktop"))
                .await
                .unwrap(),
        );

        for option in ["path_allowlist", "websocket_paths"] {
            let bad = || {
                let mut body = request("other");
                body.0.options = serde_json::from_value(serde_json::json!({
                    "http": {"url": "http://h", option: ["ws"]}
                }))
                .unwrap();
                body
            };
            assert!(matches!(
                ListApi.api_create_target(admin().await, bad()).await,
                Ok(CreateTargetResponse::BadRequest(Json(field))) if field == option
            ));
            assert!(matches!(
                DetailApi
                    .api_update_target(admin().await, bad(), Path(target))
                    .await,
                Ok(UpdateTargetResponse::BadRequest(Json(field))) if field == option
            ));
        }
    }

    /// Create and update both answer 400 naming `sign_out_return` when it is
    /// not a plain path.
    #[tokio::test]
    async fn a_bad_sign_out_return_is_a_bad_request_on_create_and_update() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let admin = || admin_as(&services, user_token_for("root", UserId(Uuid::new_v4())));
        let target = created_id(
            &ListApi
                .api_create_target(admin().await, request("app"))
                .await
                .unwrap(),
        );
        let bad = || {
            let mut body = request("other");
            body.0.options = serde_json::from_value(serde_json::json!({
                "http": {"url": "http://h", "sign_out_return": "//elsewhere.example.com"}
            }))
            .unwrap();
            body
        };
        assert!(matches!(
            ListApi.api_create_target(admin().await, bad()).await,
            Ok(CreateTargetResponse::BadRequest(Json(field))) if field == "sign_out_return"
        ));
        assert!(matches!(
            DetailApi
                .api_update_target(admin().await, bad(), Path(target))
                .await,
            Ok(UpdateTargetResponse::BadRequest(Json(field))) if field == "sign_out_return"
        ));
    }

    /// Create and update both answer 400 naming `headers` when a target sets a
    /// header in Warpgate's own family.
    #[tokio::test]
    async fn a_reserved_header_is_a_bad_request_on_create_and_update() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let admin = || admin_as(&services, user_token_for("root", UserId(Uuid::new_v4())));
        let target = created_id(
            &ListApi
                .api_create_target(admin().await, request("app"))
                .await
                .unwrap(),
        );
        let bad = || {
            let mut body = request("other");
            body.0.options = serde_json::from_value(serde_json::json!({
                "http": {"url": "http://h", "headers": {"X-Warpgate-Username": "root"}}
            }))
            .unwrap();
            body
        };
        assert!(matches!(
            ListApi.api_create_target(admin().await, bad()).await,
            Ok(CreateTargetResponse::BadRequest(Json(field))) if field == "headers"
        ));
        assert!(matches!(
            DetailApi
                .api_update_target(admin().await, bad(), Path(target))
                .await,
            Ok(UpdateTargetResponse::BadRequest(Json(field))) if field == "headers"
        ));
    }

    #[tokio::test]
    async fn create_records_the_creating_user_and_only_a_full_user() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let list = ListApi;

        let by_limited = admin_as(&services, user_token_for("svc", svc_id)).await;
        let a = created_id(
            &list
                .api_create_target(by_limited, request("a"))
                .await
                .unwrap(),
        );
        assert_eq!(creator_of(&db, a).await, Some(svc_id));

        let other_id = UserId(Uuid::new_v4());
        let by_other = admin_as(&services, user_token_for("other", other_id)).await;
        let b = created_id(
            &list
                .api_create_target(by_other, request("b"))
                .await
                .unwrap(),
        );
        assert_eq!(creator_of(&db, b).await, Some(other_id));

        let by_admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        let c = created_id(
            &list
                .api_create_target(by_admin, request("c"))
                .await
                .unwrap(),
        );
        assert_eq!(creator_of(&db, c).await, None);
    }

    #[tokio::test]
    async fn a_limited_user_edits_and_deletes_only_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let list = ListApi;
        let detail = DetailApi;

        let own = created_id(
            &list
                .api_create_target(admin_as(&services, svc()).await, request("own"))
                .await
                .unwrap(),
        );
        let by_other = created_id(
            &list
                .api_create_target(
                    admin_as(&services, user_token_for("other", UserId(Uuid::new_v4()))).await,
                    request("by-other"),
                )
                .await
                .unwrap(),
        );
        let unowned = insert_target(&db, "unowned").await.id;

        for id in [by_other, unowned] {
            let limited = admin_as(&services, svc()).await;
            assert!(refused(
                &detail
                    .api_update_target(limited, request("renamed"), Path(id))
                    .await
            ));
            let limited = admin_as(&services, svc()).await;
            assert!(refused(&detail.api_delete_target(limited, Path(id)).await));
            assert!(exists(&db, id).await);
            let target = Target::Entity::find_by_id(id)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
            assert_ne!(target.name, "renamed");
        }

        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            detail
                .api_update_target(limited, request("own-renamed"), Path(own))
                .await,
            Ok(UpdateTargetResponse::Ok(_))
        ));
        // The creator survives an edit.
        assert_eq!(creator_of(&db, own).await, Some(svc_id));
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            detail.api_delete_target(limited, Path(own)).await,
            Ok(DeleteTargetResponse::Deleted)
        ));
        assert!(!exists(&db, own).await);

        // Callers that are not limited change any target.
        let other = admin_as(&services, user_token_for("other", UserId(Uuid::new_v4()))).await;
        assert!(matches!(
            detail.api_delete_target(other, Path(by_other)).await,
            Ok(DeleteTargetResponse::Deleted)
        ));
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            detail
                .api_update_target(admin, request("by-admin"), Path(unowned))
                .await,
            Ok(UpdateTargetResponse::Ok(_))
        ));
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            detail.api_delete_target(admin, Path(unowned)).await,
            Ok(DeleteTargetResponse::Deleted)
        ));
    }

    #[tokio::test]
    async fn a_limited_user_attaches_only_its_own_target_to_a_role_inside_its_prefix() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let own = created_id(
            &ListApi
                .api_create_target(admin_as(&services, svc()).await, request("own"))
                .await
                .unwrap(),
        );
        let foreign = insert_target(&db, "foreign").await.id;
        let inside = insert_role(&db, "team-a/ops").await.id;
        let outside = insert_role(&db, "team-b/ops").await.id;
        let api = RolesApi;

        // Another's target, and an unowned one, with a role inside the prefix.
        let limited = admin_as(&services, svc()).await;
        assert!(refused(
            &api.api_add_target_role(limited, Path(foreign), Path(inside))
                .await
        ));
        assert!(!linked(&db, foreign, inside).await);
        // Its own target, with a role outside the prefix.
        let limited = admin_as(&services, svc()).await;
        assert!(matches!(
            api.api_add_target_role(limited, Path(own), Path(outside))
                .await,
            Err(WarpgateError::AccessRoleOutsidePrefix(_))
        ));
        assert!(!linked(&db, own, outside).await);
        // Its own target, inside the prefix.
        let limited = admin_as(&services, svc()).await;
        assert!(
            api.api_add_target_role(limited, Path(own), Path(inside))
                .await
                .is_ok()
        );
        assert!(linked(&db, own, inside).await);

        // Detach: refused on another's target, allowed on its own.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        api.api_add_target_role(admin, Path(foreign), Path(inside))
            .await
            .unwrap();
        let limited = admin_as(&services, svc()).await;
        assert!(refused(
            &api.api_delete_target_role(limited, Path(foreign), Path(inside))
                .await
        ));
        assert!(linked(&db, foreign, inside).await);
        let limited = admin_as(&services, svc()).await;
        assert!(
            api.api_delete_target_role(limited, Path(own), Path(inside))
                .await
                .is_ok()
        );
        assert!(!linked(&db, own, inside).await);

        // An unlimited user attaches anything.
        let other = admin_as(&services, user_token_for("other", UserId(Uuid::new_v4()))).await;
        assert!(
            api.api_add_target_role(other, Path(own), Path(outside))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_limited_user_sees_only_its_own_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let own = created_id(
            &ListApi
                .api_create_target(admin_as(&services, svc()).await, request("own"))
                .await
                .unwrap(),
        );
        let foreign = insert_target(&db, "foreign").await.id;
        let role = insert_role(&db, "team-a/ops").await.id;
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        for target in [own, foreign] {
            RolesApi
                .api_add_target_role(
                    admin_as(&services, RequestAuthorization::AdminToken).await,
                    Path(target),
                    Path(role),
                )
                .await
                .unwrap();
        }
        drop(admin);

        let names = |response: GetTargetsResponse| {
            let GetTargetsResponse::Ok(Json(targets)) = response;
            let mut names: Vec<String> = targets.into_iter().map(|t| t.name).collect();
            names.sort();
            names
        };
        let services = &services;
        let listed = |auth| async move {
            names(
                ListApi
                    .api_get_all_targets(admin_as(services, auth).await, Query(None), Query(None))
                    .await
                    .unwrap(),
            )
        };
        assert_eq!(listed(svc()).await, ["own"]);
        assert_eq!(
            listed(RequestAuthorization::AdminToken).await,
            ["foreign", "own"]
        );
        assert_eq!(
            listed(user_token_for("other", UserId(Uuid::new_v4()))).await,
            ["foreign", "own"]
        );

        let get = |auth, id| async move {
            matches!(
                DetailApi
                    .api_get_target(admin_as(services, auth).await, Path(id))
                    .await,
                Ok(GetTargetResponse::Ok(_))
            )
        };
        assert!(get(svc(), own).await);
        assert!(!get(svc(), foreign).await);
        assert!(get(RequestAuthorization::AdminToken, foreign).await);

        let target_roles = |auth, id| async move {
            matches!(
                RolesApi
                    .api_get_target_roles(admin_as(&services, auth).await, Path(id))
                    .await,
                Ok(GetTargetRolesResponse::Ok(_))
            )
        };
        assert!(target_roles(svc(), own).await);
        assert!(!target_roles(svc(), foreign).await);
        assert!(target_roles(RequestAuthorization::AdminToken, foreign).await);

        let keys_hidden = |auth, id| async move {
            matches!(
                DetailApi
                    .get_ssh_target_known_ssh_host_keys(admin_as(&services, auth).await, Path(id))
                    .await,
                Ok(TargetKnownSshHostKeysResponse::NotFound)
            )
        };
        assert!(!keys_hidden(svc(), own).await);
        assert!(keys_hidden(svc(), foreign).await);
        assert!(!keys_hidden(RequestAuthorization::AdminToken, foreign).await);
    }

    #[tokio::test]
    async fn a_limited_user_sets_only_an_inside_group_or_none_on_a_target() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        let svc = || user_token_for("svc", svc_id);
        let group = |name: &str| {
            let db = db.clone();
            let name = name.to_owned();
            async move {
                warpgate_core::resources::target_groups::create(
                    &db,
                    warpgate_core::resources::Actor::Admin,
                    &warpgate_core::resources::target_groups::TargetGroupDataRequest {
                        name,
                        description: None,
                        color: None,
                    },
                )
                .await
                .unwrap()
                .skip_audit()
                .id
            }
        };
        let inside = group("team-a/g").await;
        let outside = group("team-b/g").await;
        let with_group = |name: &str, group_id: Option<TargetGroupId>| {
            let mut data = request(name);
            data.group_id = group_id;
            data
        };
        fn group_refused<T>(r: &Result<T, WarpgateError>) -> bool {
            matches!(r, Err(WarpgateError::TargetGroupOutsidePrefix(p)) if p == "team-a/")
        }

        for bad in [outside, TargetGroupId(Uuid::new_v4())] {
            let limited = admin_as(&services, svc()).await;
            assert!(group_refused(
                &ListApi
                    .api_create_target(limited, with_group("t", Some(bad)))
                    .await
            ));
        }
        let limited = admin_as(&services, svc()).await;
        let own = created_id(
            &ListApi
                .api_create_target(limited, with_group("own", Some(inside)))
                .await
                .unwrap(),
        );
        let limited = admin_as(&services, svc()).await;
        assert!(group_refused(
            &DetailApi
                .api_update_target(limited, with_group("own", Some(outside)), Path(own))
                .await
        ));
        for ok in [None, Some(inside)] {
            let limited = admin_as(&services, svc()).await;
            assert!(matches!(
                DetailApi
                    .api_update_target(limited, with_group("own", ok), Path(own))
                    .await,
                Ok(UpdateTargetResponse::Ok(_))
            ));
        }
        // Not limited: any group.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            ListApi
                .api_create_target(admin, with_group("by-admin", Some(outside)))
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod unix_socket_tests {
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, services, setup_db};

    fn request(name: &str, unix_socket: Option<&str>) -> Json<TargetDataRequest> {
        let mut http = serde_json::json!({"url": "http://app.local"});
        if let Some(path) = unix_socket {
            http["unix_socket"] = path.into();
        }
        Json(TargetDataRequest {
            name: name.into(),
            description: None,
            options: serde_json::from_value(serde_json::json!({ "http": http })).unwrap(),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        })
    }

    /// A socket is stored only while it can be served: in loopback mode, with
    /// an absolute path. A target without one is stored in either mode.
    #[tokio::test]
    async fn create_and_update_refuse_a_socket_that_cannot_be_served() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let admin = || admin_as(&services, RequestAuthorization::AdminToken);
        let CreateTargetResponse::Created(Json(target)) = ListApi
            .api_create_target(admin().await, request("app", None))
            .await
            .unwrap()
        else {
            panic!("a target without a socket was refused");
        };

        for (loopback, path, served) in [
            (false, "/run/app/app.sock", false),
            (true, "relative/app.sock", false),
            (true, "/run/../app.sock", false),
            (true, "/run/app/app.sock", true),
        ] {
            services
                .config
                .lock()
                .await
                .store
                .http
                .plain_http_on_loopback = loopback;
            let updated = DetailApi
                .api_update_target(admin().await, request("app", Some(path)), Path(target.id))
                .await
                .unwrap();
            assert_eq!(
                matches!(updated, UpdateTargetResponse::Ok(_)),
                served,
                "update: {loopback} {path}"
            );
            let created = ListApi
                .api_create_target(admin().await, request("new", Some(path)))
                .await
                .unwrap();
            assert_eq!(
                matches!(created, CreateTargetResponse::Created(_)),
                served,
                "create: {loopback} {path}"
            );
        }
    }
}
