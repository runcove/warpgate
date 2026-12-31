use poem_openapi::param::Path;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{EntityTrait, ModelTrait};
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_core::resources::audit;
use warpgate_db_entities::KnownHost;

use super::AdminContext;
use super::common::begin_own_known_host_write;

pub struct Api;

#[derive(ApiResponse)]
pub(super) enum DeleteSSHKnownHostResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/ssh/known-hosts/:id",
        method = "delete",
        operation_id = "delete_ssh_known_host"
    )]
    pub(super) async fn api_ssh_delete_known_host(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteSSHKnownHostResponse, WarpgateError> {
        let refusal = admin.require(AdminPermission::ConfigEdit).err();

        let db = &admin.services().db;

        let known_host = KnownHost::Entity::find_by_id(id.0).one(db).await?;

        // A limited caller may remove only the host keys that only its own SSH
        // targets rely on; for anything else, or an entry that does not exist,
        // it is refused as before.
        let own = match (refusal, &known_host) {
            (None, _) => None,
            (Some(refusal), None) => return Err(refusal),
            (Some(refusal), Some(known)) => {
                Some(begin_own_known_host_write(&admin, refusal, &known.host, known.port).await?)
            }
        };

        match known_host {
            Some(known_host) => {
                if let Some(txn) = own {
                    known_host.clone().delete(&txn).await?;
                    txn.commit().await?;
                } else {
                    known_host.clone().delete(db).await?;
                }
                audit::deleted(admin.changed_by(), &known_host);
                Ok(DeleteSSHKnownHostResponse::Deleted)
            }
            None => Ok(DeleteSSHKnownHostResponse::NotFound),
        }
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ActiveModelTrait, Set};
    use warpgate_common::{AdminPermissionSet, UserId};
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{
        admin_as, admin_with, insert_ssh_target, services, setup_db, user_token_for,
    };

    async fn known_host(
        db: &sea_orm::DatabaseConnection,
        host: &str,
        port: i32,
    ) -> KnownHost::Model {
        KnownHost::ActiveModel {
            id: Set(Uuid::new_v4()),
            host: Set(host.into()),
            port: Set(port),
            key_type: Set("ssh-ed25519".into()),
            key_base64: Set("AAAA".into()),
        }
        .insert(db)
        .await
        .unwrap()
    }

    fn refused<T>(result: &Result<T, WarpgateError>) -> bool {
        matches!(result, Err(WarpgateError::NoAdminPermission(_)))
    }

    #[tokio::test]
    async fn a_limited_caller_deletes_only_host_keys_of_its_own_ssh_targets() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        insert_ssh_target(&db, "own", "vm-1.internal", Some(2222), Some(svc_id)).await;
        insert_ssh_target(
            &db,
            "other",
            "vm-3.internal",
            Some(22),
            Some(UserId(Uuid::new_v4())),
        )
        .await;
        let mine = known_host(&db, "vm-1.internal", 2222).await;
        let wrong_port = known_host(&db, "vm-1.internal", 22).await;
        let theirs = known_host(&db, "vm-3.internal", 22).await;
        let api = Api;
        let limited = || async {
            admin_with(
                &services,
                user_token_for("svc", svc_id),
                AdminPermissionSet::limited_subset(),
            )
            .await
        };

        for id in [theirs.id, wrong_port.id, Uuid::new_v4()] {
            assert!(refused(
                &api.api_ssh_delete_known_host(limited().await, Path(id))
                    .await
            ));
        }
        assert_eq!(KnownHost::Entity::find().all(&db).await.unwrap().len(), 3);
        assert!(matches!(
            api.api_ssh_delete_known_host(limited().await, Path(mine.id))
                .await,
            Ok(DeleteSSHKnownHostResponse::Deleted)
        ));
        assert_eq!(KnownHost::Entity::find().all(&db).await.unwrap().len(), 2);

        // Callers with ConfigEdit delete any entry, and a missing one is still a 404.
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            api.api_ssh_delete_known_host(admin, Path(theirs.id)).await,
            Ok(DeleteSSHKnownHostResponse::Deleted)
        ));
        let admin = admin_as(&services, RequestAuthorization::AdminToken).await;
        assert!(matches!(
            api.api_ssh_delete_known_host(admin, Path(Uuid::new_v4()))
                .await,
            Ok(DeleteSSHKnownHostResponse::NotFound)
        ));
    }
}
