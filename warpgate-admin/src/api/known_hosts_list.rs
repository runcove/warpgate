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
use super::common::{begin_own_known_host_write, limited_caller_ssh_endpoints};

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
        // A limited caller may register the host keys that only its own SSH
        // targets rely on, and nothing else in the configuration.
        let own = match admin.require(AdminPermission::ConfigEdit) {
            Ok(()) => None,
            Err(refusal) => {
                Some(begin_own_known_host_write(&admin, refusal, &body.host, body.port).await?)
            }
        };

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
        };
        let model = if let Some(txn) = own {
            let model = model.insert(&txn).await?;
            txn.commit().await?;
            model
        } else {
            model.insert(db).await?
        };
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
    use std::time::Duration;

    use poem_openapi::param::Path;
    use sea_orm::{DatabaseConnection, IntoActiveModel};
    use serde_json::{Value, json};
    use uuid::Uuid;
    use warpgate_common::{AdminPermissionSet, TargetId, UserId};
    use warpgate_common_http::RequestAuthorization;
    use warpgate_core::Services;
    use warpgate_core::resources::{Actor, targets};
    use warpgate_db_entities::{Target, begin_write};

    use super::*;
    use crate::api::test_support::{
        admin_as, admin_with, insert_ssh_target, services, setup_db, setup_file_db, user_token_for,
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

    /// The gateway with the limited account `svc`, for the host keys of targets
    /// that differ in who uses their address.
    struct Gateway {
        services: Services,
        acc: UserId,
    }

    impl Gateway {
        async fn new() -> Self {
            Self::over(setup_db().await).await
        }

        async fn over(db: DatabaseConnection) -> Self {
            Self {
                services: services(&db, &[("svc", "team-a/")]).await,
                acc: UserId(Uuid::new_v4()),
            }
        }

        async fn limited(&self) -> AdminContext {
            admin_with(
                &self.services,
                user_token_for("svc", self.acc),
                AdminPermissionSet::limited_subset(),
            )
            .await
        }

        /// An SSH target of `creator`, with `options` on top of the address.
        async fn target(&self, creator: Option<UserId>, host: &str, options: Value) -> TargetId {
            let db = &self.services.db;
            let name = Uuid::new_v4().to_string();
            let target = insert_ssh_target(db, &name, host, None, creator).await;
            let mut all = target.options.clone();
            all["ssh"]
                .as_object_mut()
                .unwrap()
                .extend(options.as_object().unwrap().clone());
            let id = target.id;
            let mut target = target.into_active_model();
            target.options = Set(all);
            target.update(db).await.unwrap();
            id
        }

        async fn delete(&self, admin: AdminContext, id: Uuid) -> Result<(), WarpgateError> {
            crate::api::known_hosts_detail::Api
                .api_ssh_delete_known_host(admin, Path(id))
                .await
                .map(|_| ())
        }

        /// Adds a host key of `host` as `admin` and returns its id.
        async fn add(&self, admin: AdminContext, host: &str) -> Result<Uuid, WarpgateError> {
            let AddSshKnownHostResponse::Ok(Json(added)) =
                Api.add_ssh_known_host(admin, entry(host, 22)).await?;
            Ok(added.id)
        }

        /// The limited account neither adds nor deletes a host key of `host`;
        /// the administrators do both.
        async fn assert_held(&self, host: &str, why: &str) {
            for auth in [
                RequestAuthorization::AdminToken,
                user_token_for("root", UserId(Uuid::new_v4())),
            ] {
                let admin = || admin_as(&self.services, auth.clone());
                let id = self.add(admin().await, host).await.unwrap();
                for result in [
                    self.add(self.limited().await, host).await.map(|_| ()),
                    self.delete(self.limited().await, id).await,
                ] {
                    assert!(
                        matches!(result, Err(WarpgateError::LimitedKnownHost)),
                        "{why}: {result:?}"
                    );
                }
                self.delete(admin().await, id).await.unwrap();
            }
        }

        /// The limited account registers a host key of `host`, and after a
        /// rebuild replaces it.
        async fn assert_free(&self, host: &str, why: &str) {
            let old = self.add(self.limited().await, host).await.expect(why);
            self.delete(self.limited().await, old).await.expect(why);
            let new = self.add(self.limited().await, host).await.expect(why);
            self.delete(self.limited().await, new).await.expect(why);
        }
    }

    #[tokio::test]
    async fn a_host_key_is_not_added_once_the_target_has_left_the_address() {
        // Deleted, or moved, by a request that is under way when the key comes.
        for deleted in [true, false] {
            let (db, _dir) = setup_file_db().await;
            let gateway = Gateway::over(db.clone()).await;
            let id = gateway.target(Some(gateway.acc), "vm", json!({})).await;
            let limited = gateway.limited().await;

            let leaving = begin_write(&db).await.unwrap();
            if deleted {
                let _ = targets::delete(&leaving, Actor::Admin, id).await.unwrap();
            } else {
                let options = json!({"ssh": {"host": "elsewhere"}});
                let moved = targets::TargetDataRequest {
                    name: "vm".into(),
                    description: None,
                    options: serde_json::from_value(options).unwrap(),
                    rate_limit_bytes_per_second: None,
                    group_id: None,
                    ticket_max_duration_seconds: None,
                    ticket_requests_disabled: false,
                    ticket_require_approval: false,
                    require_approval: false,
                    ticket_max_uses: None,
                };
                targets::update_limited(&leaving, Actor::Admin, id, &moved)
                    .await
                    .unwrap()
                    .skip_audit();
            }
            let (added, ()) = tokio::join!(gateway.add(limited, "vm"), async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                leaving.commit().await.unwrap();
            });

            assert!(refused(&added), "deleted: {deleted}: {added:?}");
            let stored = KnownHost::Entity::find().all(&db).await.unwrap();
            assert!(stored.is_empty(), "deleted: {deleted}");
        }
    }

    #[tokio::test]
    async fn a_host_key_is_not_deleted_once_a_target_of_others_uses_it() {
        let (db, _dir) = setup_file_db().await;
        let gateway = Gateway::over(db.clone()).await;
        let own = gateway.target(Some(gateway.acc), "vm", json!({})).await;
        let known = gateway.add(gateway.limited().await, "vm").await.unwrap();
        let limited = gateway.limited().await;

        let arriving = begin_write(&db).await.unwrap();
        let mut other = Target::Entity::find_by_id(own)
            .one(&arriving)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        other.id = Set(TargetId(Uuid::new_v4()));
        other.name = Set("other".into());
        other.creator_user_id = Set(None);
        other.insert(&arriving).await.unwrap();
        let (deleted, ()) = tokio::join!(gateway.delete(limited, known), async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            arriving.commit().await.unwrap();
        });

        assert!(
            matches!(deleted, Err(WarpgateError::LimitedKnownHost)),
            "{deleted:?}"
        );
        let stored = KnownHost::Entity::find().all(&db).await.unwrap();
        assert_eq!(stored.len(), 1);
    }

    fn password(password: &str) -> Value {
        json!({"auth": {"kind": "password", "password": password}})
    }

    #[tokio::test]
    async fn a_limited_caller_leaves_the_host_keys_of_targets_of_others() {
        for (own, other) in [
            ("vm.internal", "vm.internal"),
            ("vm.internal", "VM.Internal."),
            ("VM.internal", "vm.internal"),
            ("10.0.0.1", "::ffff:10.0.0.1"),
            ("fd00::1", "FD00:0:0::0001"),
        ] {
            for creator in [None, Some(UserId(Uuid::new_v4()))] {
                let gateway = Gateway::new().await;
                gateway.target(Some(gateway.acc), own, json!({})).await;
                gateway.assert_free(own, own).await;
                gateway.target(creator, other, json!({})).await;
                gateway.assert_held(own, other).await;
            }
        }

        // One port further is another address, whoever uses it.
        let gateway = Gateway::new().await;
        gateway.target(Some(gateway.acc), "h", json!({})).await;
        gateway.target(None, "h", json!({"port": 23})).await;
        gateway.assert_free("h", "another port").await;

        // The target of somebody else goes through the jump host.
        let jump = gateway.target(Some(gateway.acc), "jump", json!({})).await;
        gateway.assert_free("jump", "unused").await;
        gateway
            .target(None, "behind", json!({"jump_host": jump}))
            .await;
        gateway.assert_held("jump", "a jump host").await;
    }

    #[tokio::test]
    async fn a_limited_caller_leaves_the_host_keys_a_stored_credential_relies_on() {
        let envelope = format!("wgenc:v1:abcdef12:{}", "QUJD".repeat(13));
        let stored = [
            password("secret://vault/kv/other#password"),
            password(&envelope),
            json!({"auth": {"kind": "publickey", "key_id": Uuid::new_v4()}}),
        ];
        for options in stored {
            let gateway = Gateway::new().await;
            let own = Some(gateway.acc);
            let why = options.to_string();
            let first = gateway.target(own, "first", json!({})).await;
            let second = gateway
                .target(own, "second", json!({"jump_host": first}))
                .await;
            for host in ["first", "second"] {
                gateway.assert_free(host, &why).await;
            }
            let mut behind = options.clone();
            behind["jump_host"] = json!(second);
            gateway.target(own, "vm", behind).await;
            // Another target of the account at the address changes nothing.
            gateway.target(own, "vm", json!({})).await;
            for host in ["first", "second", "vm"] {
                gateway.assert_held(host, &why).await;
            }

            gateway.target(own, "direct", options).await;
            gateway.assert_held("direct", &why).await;
        }

        let gateway = Gateway::new().await;
        for (host, options) in [
            ("default-keys", json!({"auth": {"kind": "publickey"}})),
            ("typed-in", password("typed in")),
        ] {
            gateway.target(Some(gateway.acc), host, options).await;
            gateway.assert_free(host, host).await;
        }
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
