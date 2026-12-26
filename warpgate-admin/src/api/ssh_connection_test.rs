use poem_openapi::payload::{Json, PlainText};
use poem_openapi::{ApiResponse, Object, OpenApi};
use russh::keys::PublicKeyBase64;
use uuid::Uuid;
use warpgate_common::{AdminPermission, TargetId, UserSessionId, WarpgateError};
use warpgate_protocol_ssh::{RCCommand, RCEvent, RemoteClient, resolve_ssh_chain_for_admin};

use super::AdminContext;
use crate::api::common::require_target_owned;

pub struct Api;

#[derive(Object)]
struct CheckSshHostKeyRequest {
    target_id: TargetId,
}

#[derive(Object)]
struct CheckSshHostKeyResponseBody {
    remote_key_type: String,
    remote_key_base64: String,
}

#[derive(ApiResponse)]
enum CheckSshHostKeyResponse {
    #[oai(status = 200)]
    Ok(Json<CheckSshHostKeyResponseBody>),
    #[oai(status = 500)]
    Error(PlainText<String>),
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/ssh/check-host-key",
        method = "post",
        operation_id = "check_ssh_host_key"
    )]
    async fn api_ssh_check_host_key(
        &self,
        admin: AdminContext,
        body: Json<CheckSshHostKeyRequest>,
    ) -> Result<CheckSshHostKeyResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        require_target_owned(&admin, "check SSH host key", body.target_id).await?;

        let ssh_chain =
            resolve_ssh_chain_for_admin(admin.services(), body.target_id, admin.auth.username())
                .await?;

        let Some(target) = ssh_chain.last() else {
            return Err(WarpgateError::InconsistentState(
                "Did not resolve SSH chain".into(),
            ));
        };
        let (target_host, target_port) = (target.ssh_options.host.clone(), target.ssh_options.port);

        let ssh_chain = ssh_chain
            .into_iter()
            .map(|x| x.ssh_options)
            .collect::<Vec<_>>();

        let mut handles =
            RemoteClient::create(UserSessionId(Uuid::new_v4()), admin.services().clone())?;
        // Not `Connect`: that would go on to authenticate to the target once
        // the key had been reported, opening a session nothing is attached to.
        let _ = handles.command_tx.send((
            RCCommand::CheckHostKey {
                chain: ssh_chain,
                requested_by: admin
                    .auth
                    .username()
                    .cloned()
                    .unwrap_or_else(|| "admin-token".to_owned()),
            },
            None,
        ));

        let fut = async move {
            let key = loop {
                match handles.event_rx.recv().await {
                    Some(RCEvent::HostKeyReceived(key, host, port))
                        if host == target_host && port == target_port =>
                    {
                        break key;
                    }
                    Some(RCEvent::HostKeyUnknown(_, host, port, reply)) => {
                        // this is a jump host, target key would hit  HostKeyReceived
                        let _ = reply.send(false);
                        anyhow::bail!("Jump host {host}:{port} has an untrusted host key");
                    }
                    Some(RCEvent::ConnectionError(err)) => return Err(anyhow::Error::from(err)),
                    Some(RCEvent::Error(err)) => return Err(err.into()),
                    None => anyhow::bail!("Failed to connect to target"),
                    _ => (),
                }
            };
            anyhow::Ok(key)
        };

        // Result is matched manually since we need to manually format
        // the error message with :# to included the nested errors here
        match fut.await {
            Ok(key) => Ok(CheckSshHostKeyResponse::Ok(Json(
                CheckSshHostKeyResponseBody {
                    remote_key_type: key.algorithm().as_str().into(),
                    remote_key_base64: key.public_key_base64(),
                },
            ))),
            Err(err) => Ok(CheckSshHostKeyResponse::Error(PlainText(format!(
                "{err:#}"
            )))),
        }
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::UserId;

    use super::*;
    use crate::api::test_support::{
        admin_as, insert_ssh_target, services, setup_db, user_token_for,
    };

    #[tokio::test]
    async fn a_limited_user_checks_the_host_key_of_its_own_targets_only() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let svc_id = UserId(Uuid::new_v4());
        // Port 1 on loopback: nothing answers, so a check that is let
        // through ends in a connection error at once.
        let own = insert_ssh_target(&db, "own", "127.0.0.1", Some(1), Some(svc_id)).await;
        let by_other = insert_ssh_target(
            &db,
            "by-other",
            "127.0.0.1",
            Some(1),
            Some(UserId(Uuid::new_v4())),
        )
        .await;
        let unowned = insert_ssh_target(&db, "unowned", "127.0.0.1", Some(1), None).await;
        let check = |target_id| {
            let services = &services;
            async move {
                let limited = admin_as(services, user_token_for("svc", svc_id)).await;
                Api.api_ssh_check_host_key(limited, Json(CheckSshHostKeyRequest { target_id }))
                    .await
            }
        };

        for target in [&by_other, &unowned] {
            assert!(matches!(
                check(target.id).await,
                Err(WarpgateError::TargetNotOwned)
            ));
        }
        assert!(!matches!(
            check(own.id).await,
            Err(WarpgateError::TargetNotOwned)
        ));
    }
}
