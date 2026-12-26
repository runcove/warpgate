use std::str::FromStr;

use anyhow::Context;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use russh::keys::{Algorithm, PublicKey};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_core::resources::audit;
use warpgate_db_entities::KnownHost;

use super::AdminContext;
use super::common::{is_own_ssh_endpoint, limited_caller_ssh_endpoints};

pub struct Api;

#[derive(ApiResponse)]
enum GetSSHKnownHostsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<KnownHost::Model>>),
}

#[derive(ApiResponse)]
enum AddSshKnownHostResponse {
    #[oai(status = 200)]
    Ok(Json<KnownHost::Model>),
}

#[derive(Object)]
struct AddSshKnownHostRequest {
    host: String,
    #[oai(validator(minimum(value = "1"), maximum(value = "65535")))]
    port: i32,
    key_type: String,
    key_base64: String,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/ssh/known-hosts",
        method = "post",
        operation_id = "add_ssh_known_host"
    )]
    async fn add_ssh_known_host(
        &self,
        admin: AdminContext,
        body: Json<AddSshKnownHostRequest>,
    ) -> Result<AddSshKnownHostResponse, WarpgateError> {
        // A limited caller may register the host keys of its own SSH targets
        // and nothing else in the configuration.
        if let Err(refusal) = admin.require(AdminPermission::ConfigEdit)
            && !is_own_ssh_endpoint(&admin, &body.host, body.port).await?
        {
            return Err(refusal);
        }

        // Validate
        Algorithm::from_str(&body.key_type).context("parsing key type")?;
        PublicKey::from_openssh(&format!("{} {}", body.key_type, body.key_base64))
            .context("parsing key")?;

        let db = &admin.services().db;
        let model = KnownHost::ActiveModel {
            id: Set(Uuid::new_v4()),
            host: Set(body.host.clone()),
            port: Set(body.port),
            key_type: Set(body.key_type.clone()),
            key_base64: Set(body.key_base64.clone()),
        }
        .insert(db)
        .await?;
        audit::created(db, admin.changed_by(), &model).await;
        Ok(AddSshKnownHostResponse::Ok(Json(model)))
    }

    #[oai(
        path = "/ssh/known-hosts",
        method = "get",
        operation_id = "get_ssh_known_hosts"
    )]
    async fn get_ssh_known_hosts(
        &self,
        admin: AdminContext,
    ) -> Result<GetSSHKnownHostsResponse, WarpgateError> {
        let own = if let Err(refusal) = admin.require(AdminPermission::ConfigEdit) {
            match limited_caller_ssh_endpoints(&admin).await? {
                Some(endpoints) => Some(endpoints),
                None => return Err(refusal),
            }
        } else {
            None
        };

        let db = &admin.services().db;
        let mut hosts = KnownHost::Entity::find().all(db).await?;
        if let Some(endpoints) = own {
            hosts.retain(|host| endpoints.contains(&(host.host.clone(), host.port)));
        }
        Ok(GetSSHKnownHostsResponse::Ok(Json(hosts)))
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::{AdminPermissionSet, UserId};
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, admin_with, insert_ssh_target, services, setup_db, user_token_for,
    };

    const KEY_TYPE: &str = "ssh-ed25519";
    const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn entry(host: &str, port: i32) -> Json<AddSshKnownHostRequest> {
        Json(AddSshKnownHostRequest {
            host: host.into(),
            port,
            key_type: KEY_TYPE.into(),
            key_base64: KEY.into(),
        })
    }

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::NoAdminPermission(_)))
    }

    #[tokio::test]
    async fn a_limited_caller_registers_host_keys_only_for_its_own_ssh_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        insert_ssh_target(&db, "own", "vm-1.internal", Some(2222), Some(svc_id)).await;
        insert_ssh_target(&db, "own-default", "vm-2.internal", None, Some(svc_id)).await;
        insert_ssh_target(
            &db,
            "other",
            "vm-3.internal",
            Some(22),
            Some(UserId(Uuid::new_v4())),
        )
        .await;
        insert_ssh_target(&db, "unowned", "vm-4.internal", Some(22), None).await;
        let api = Api;
        let limited = || async {
            admin_with(
                &services,
                user_token_for("svc", svc_id),
                AdminPermissionSet::limited_subset(),
            )
            .await
        };

        assert!(
            api.add_ssh_known_host(limited().await, entry("vm-1.internal", 2222))
                .await
                .is_ok()
        );
        assert!(
            api.add_ssh_known_host(limited().await, entry("vm-2.internal", 22))
                .await
                .is_ok()
        );
        // The wrong port, another caller's target, an unowned target and a host
        // that is no target are all refused.
        for (host, port) in [
            ("vm-1.internal", 22),
            ("vm-3.internal", 22),
            ("vm-4.internal", 22),
            ("elsewhere.internal", 22),
        ] {
            let result = api
                .add_ssh_known_host(limited().await, entry(host, port))
                .await;
            assert!(refused(&result), "{host}:{port}");
        }
        assert_eq!(KnownHost::Entity::find().all(&db).await.unwrap().len(), 2);

        // The list shows only the caller's own entries; the full list is for
        // ConfigEdit.
        let full = admin_as(&services, RequestAuthorization::AdminToken).await;
        api.add_ssh_known_host(full, entry("vm-3.internal", 22))
            .await
            .unwrap();
        let GetSSHKnownHostsResponse::Ok(Json(own)) =
            api.get_ssh_known_hosts(limited().await).await.unwrap();
        assert_eq!(own.len(), 2);
        assert!(own.iter().all(|h| h.host != "vm-3.internal"));
        let full = admin_as(&services, RequestAuthorization::AdminToken).await;
        let GetSSHKnownHostsResponse::Ok(Json(all)) = api.get_ssh_known_hosts(full).await.unwrap();
        assert_eq!(all.len(), 3);
    }

    #[tokio::test]
    async fn callers_that_are_not_limited_are_unchanged() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let owner = UserId(Uuid::new_v4());
        insert_ssh_target(&db, "own", "vm-1.internal", Some(22), Some(owner)).await;
        let api = Api;

        // A user that is not listed has no exception, even for a target it created.
        let unlisted = admin_with(
            &services,
            user_token_for("someone", owner),
            AdminPermissionSet::limited_subset(),
        )
        .await;
        assert!(refused(
            &api.add_ssh_known_host(unlisted, entry("vm-1.internal", 22))
                .await
        ));
        let unlisted = admin_with(
            &services,
            user_token_for("someone", owner),
            AdminPermissionSet::limited_subset(),
        )
        .await;
        assert!(refused(&api.get_ssh_known_hosts(unlisted).await));

        // ConfigEdit still adds any entry, listed or not.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(
            api.add_ssh_known_host(admin, entry("anywhere.internal", 22))
                .await
                .is_ok()
        );
    }
}
