//! The authorization flow shared by the database protocols (MySQL, PostgreSQL).
//!
//! Both speak the same sequence — IP block, user lockout, credential policy,
//! brute-force accounting, target authorization — and differ only in how they
//! word a handful of messages. That difference is [`DbAuthTransport`];
//! everything else is [`run_db_authorization`], so the two protocols cannot
//! drift apart on any of the security-relevant steps.

use std::net::IpAddr;

use tracing::{error, info, warn};
use url::Url;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, CredentialKind, RememberApprovalBy,
};
use warpgate_common::{Protocol, Secret, UserSessionId, WarpgateError};

use crate::approvals::{GateOutcome, GatedConnection};
use crate::auth::{submit_credential, unless_refused};
use crate::auth_state_store::TIMEOUT;
use crate::target_refusals::RequestOrigin;
use crate::{
    ApprovedTarget, AuthorizedIdentity, Services, TargetAuthorization, authorize_and_spend_ticket,
    wait_for_auth_completion,
};

/// Credential kinds the database protocols can collect. In-browser approval
/// is only offered where the protocol can show the prompt.
const fn supported_credential_kinds(web_approval: bool) -> &'static [CredentialKind] {
    if web_approval {
        &[CredentialKind::Password, CredentialKind::WebUserApproval]
    } else {
        &[CredentialKind::Password]
    }
}

/// Proof that the success message has not been sent yet. Exactly one is minted
/// per login and consumed by [`DbAuthTransport::send_auth_ok`], so a second send
/// doesn't compile — both protocols' clients treat a repeat as a protocol error.
#[non_exhaustive]
pub struct AuthOkPermit;

#[allow(async_fn_in_trait)]
pub trait DbAuthTransport {
    /// The owning protocol's error type. Core failures must convert into it so
    /// the flow can propagate rather than fail open.
    type Error: From<WarpgateError>;

    const PROTOCOL: Protocol;

    /// Whether this protocol can present a web-approval prompt mid-authentication.
    /// When false, a policy requiring web approval denies before the success
    /// message is sent, so the client sees a clean denial rather than an OK packet
    /// immediately followed by an error.
    const SUPPORTS_WEB_APPROVAL: bool;

    /// Ask the client for a password. `Ok(None)` means this protocol has no way
    /// to ask again — MySQL sends its password once, inside the handshake — and
    /// the login is denied.
    async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, Self::Error>;

    /// Report a successful authentication. Consumes the login's only
    /// [`AuthOkPermit`], which is what limits it to one call.
    async fn send_auth_ok(&mut self, permit: AuthOkPermit) -> Result<(), Self::Error>;

    /// The gateway's externally reachable URL. Supplied by the protocol because
    /// deriving it lives in a crate above this one.
    async fn external_url(&mut self) -> Result<Url, Self::Error>;

    /// Show the user the web-approval link. `Ok(false)` if this protocol has no
    /// way to display one mid-authentication, which denies the login.
    async fn send_web_approval_prompt(
        &mut self,
        url: &Url,
        identification_string: &str,
    ) -> Result<bool, Self::Error>;

    /// Tell the client the login was denied.
    async fn send_denied(&mut self) -> Result<(), Self::Error>;

    /// Announce to the client that session is waiting for admin approval.
    /// The impl may take and consume the auth_ok permit at this point.
    async fn notify_awaiting_admin_approval(
        &mut self,
        _auth_ok: &mut Option<AuthOkPermit>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

async fn hold_for_admin_approval<T: DbAuthTransport>(
    transport: &mut T,
    services: &Services,
    authorization: TargetAuthorization,
    session_id: UserSessionId,
    connection: GatedConnection,
    auth_ok: &mut Option<AuthOkPermit>,
) -> Result<GateOutcome, T::Error> {
    services
        .require_admin_approval(authorization, session_id, connection, || async move {
            transport.notify_awaiting_admin_approval(auth_ok).await
        })
        .await
}

/// Authorizes a database-protocol login end to end.
///
/// `Ok(None)` means the login was denied and the client has already been told;
/// the caller only has to stop. A returned [`ApprovedTarget`] is proof the user
/// may open the target it names *and* that any administrator gate on it let this
/// connection through.
pub async fn run_db_authorization<T: DbAuthTransport>(
    transport: &mut T,
    services: &Services,
    session_id: UserSessionId,
    selector: AuthSelector,
    remote_ip: IpAddr,
) -> Result<Option<ApprovedTarget>, T::Error> {
    match selector {
        AuthSelector::User {
            username,
            target_name,
        } => {
            authorize_user(
                transport,
                services,
                session_id,
                &username,
                &target_name,
                remote_ip,
                AuthOkPermit,
            )
            .await
        }
        AuthSelector::Ticket { secret } => {
            let Some(authorization) = authorize_and_spend_ticket(
                &services.db,
                &services.login_protection,
                &secret,
                Some(remote_ip),
                T::PROTOCOL,
                &services.post_quantum_policy().await?,
            )
            .await?
            else {
                transport.send_denied().await?;
                return Ok(None);
            };

            info!(
                "Authorized for {} with a ticket",
                authorization.target().name
            );
            let mut auth_ok = Some(AuthOkPermit);

            let outcome = hold_for_admin_approval(
                transport,
                services,
                authorization,
                session_id,
                GatedConnection {
                    remote_ip: Some(remote_ip),
                    // tickets aren't stable credential fingerprints
                    credentials: RememberApprovalBy::Nothing,
                },
                &mut auth_ok,
            )
            .await;

            let Some(approved) = outcome?.approved() else {
                warn!("Session was not approved by an administrator");
                transport.send_denied().await?;
                return Ok(None);
            };

            if let Some(permit) = auth_ok.take() {
                transport.send_auth_ok(permit).await?;
            }
            Ok(Some(approved))
        }
    }
}

/// Sends the refusal. A client that wasn't asked for its password is asked
/// first, and its answer isn't used.
async fn send_refusal<T: DbAuthTransport>(
    transport: &mut T,
    password_asked: bool,
) -> Result<(), T::Error> {
    if !password_asked {
        transport.prompt_password().await?;
    }
    transport.send_denied().await
}

async fn authorize_user<T: DbAuthTransport>(
    transport: &mut T,
    services: &Services,
    session_id: UserSessionId,
    username: &str,
    target_name: &str,
    remote_ip: IpAddr,
    auth_ok: AuthOkPermit,
) -> Result<Option<ApprovedTarget>, T::Error> {
    let state_arc = services
        .create_auth_state(
            &session_id,
            username,
            T::PROTOCOL,
            target_name,
            supported_credential_kinds(T::SUPPORTS_WEB_APPROVAL),
            Some(remote_ip),
            Some("password"),
        )
        .await;
    let state_arc = match unless_refused(state_arc) {
        Ok(Some(state_arc)) => state_arc,
        Ok(None) => {
            send_refusal(transport, false).await?;
            return Ok(None);
        }
        Err(error) => {
            // The reason goes to the log even if the client is gone by now
            let _ = send_refusal(transport, false).await;
            return Err(error.into());
        }
    };
    let mut password_asked = false;

    // Sent before the approval prompt because some clients discard anything that
    // arrives ahead of it, which spends the permit early.
    let mut auth_ok = Some(auth_ok);

    loop {
        let verification = state_arc.lock().await.verify();

        match verification {
            AuthResult::Accepted { user_info } => {
                let identity = {
                    let state = state_arc.lock().await;
                    AuthorizedIdentity::from_auth_state(&state)
                };
                // Verified `Accepted` a moment ago; a state that no longer is
                // means the login was concurrently rejected — deny.
                let Some(identity) = identity else {
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let Some(authorization) = services
                    .authorize_target_by_name(
                        &identity,
                        target_name,
                        RequestOrigin {
                            session_id: Some(session_id),
                            client_ip: Some(remote_ip.to_string()),
                        },
                    )
                    .await?
                else {
                    warn!("Target {target_name} not authorized for user {username}");
                    services
                        .login_protection
                        .note_failed_login(remote_ip, username, T::PROTOCOL, "password")
                        .await;
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let credentials = state_arc.lock().await.remembered_by();
                let Some(approved) = hold_for_admin_approval(
                    transport,
                    services,
                    authorization,
                    session_id,
                    GatedConnection {
                        remote_ip: Some(remote_ip),
                        credentials,
                    },
                    &mut auth_ok,
                )
                .await?
                .approved() else {
                    warn!("Session was not approved by an administrator");
                    transport.send_denied().await?;
                    return Ok(None);
                };

                if let Some(permit) = auth_ok.take() {
                    transport.send_auth_ok(permit).await?;
                }

                let _ = services
                    .login_protection
                    .clear_failed_attempts(&remote_ip, &user_info.username)
                    .await;

                return Ok(Some(approved));
            }

            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::Password) => {
                password_asked = true;
                let Some(password) = transport.prompt_password().await? else {
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let outcome = submit_credential(
                    &mut *state_arc.lock().await,
                    AuthCredential::Password(password),
                    services.config_provider.as_ref(),
                    &services.login_protection,
                )
                .await;

                match unless_refused(outcome) {
                    Ok(Some(outcome)) if outcome.is_valid() => (),
                    Ok(_) => {
                        transport.send_denied().await?;
                        return Ok(None);
                    }
                    Err(error) => {
                        let _ = transport.send_denied().await;
                        return Err(error.into());
                    }
                }
            }

            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::WebUserApproval) => {
                if services.try_web_approval_bypass(&state_arc).await? {
                    continue;
                }

                // Deny before the success message is sent: a protocol that can't
                // show the prompt would otherwise reach `send_denied` having
                // already spent the permit, sending the client OK then error.
                if !T::SUPPORTS_WEB_APPROVAL {
                    warn!(
                        protocol = %T::PROTOCOL,
                        "Web user approval is required but not supported by this protocol"
                    );
                    send_refusal(transport, password_asked).await?;
                    return Ok(None);
                }

                let identification_string =
                    state_arc.lock().await.identification_string().to_owned();

                let external_url = match transport.external_url().await {
                    Ok(url) => url,
                    Err(error) => {
                        error!("Failed to construct external URL");
                        transport.send_denied().await?;
                        return Err(error);
                    }
                };
                let login_url = state_arc
                    .lock()
                    .await
                    .construct_web_approval_url(external_url);

                if let Some(permit) = auth_ok.take() {
                    transport.send_auth_ok(permit).await?;
                }

                if !transport
                    .send_web_approval_prompt(&login_url, &identification_string)
                    .await?
                {
                    transport.send_denied().await?;
                    return Ok(None);
                }

                state_arc.lock().await.awaiting_web_approval(*TIMEOUT);
                if !matches!(
                    wait_for_auth_completion(&state_arc).await,
                    AuthResult::Accepted { .. }
                ) {
                    warn!("Web user approval failed");
                    transport.send_denied().await?;
                    return Ok(None);
                }
            }

            // A factor this protocol can't collect.
            AuthResult::Need(_) => {
                send_refusal(transport, password_asked).await?;
                return Ok(None);
            }

            AuthResult::Rejected => {
                services
                    .login_protection
                    .note_failed_login(remote_ip, username, T::PROTOCOL, "password")
                    .await;
                send_refusal(transport, password_asked).await?;
                return Ok(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
        PaginatorTrait, Set,
    };
    use uuid::Uuid;
    use warpgate_common::helpers::hash::hash_password;
    use warpgate_common::{UserId, UserRequireCredentialsPolicy};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{FailedLoginAttempt, PasswordCredential, User};
    use warpgate_db_migrations::migrate_database;

    use super::*;
    use crate::approvals::tests::delivery::test_services;

    /// The client's side of a login as MySQL (`PROMPTS` false: the password
    /// is there from the start) or PostgreSQL has it, with what the client saw.
    struct Client<const PROMPTS: bool> {
        password: Option<&'static str>,
        seen: Vec<&'static str>,
    }

    impl<const PROMPTS: bool> DbAuthTransport for Client<PROMPTS> {
        type Error = WarpgateError;

        const PROTOCOL: Protocol = if PROMPTS {
            Protocol::Postgres
        } else {
            Protocol::MySql
        };
        const SUPPORTS_WEB_APPROVAL: bool = PROMPTS;

        async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, WarpgateError> {
            if PROMPTS {
                self.seen.push("password prompt");
            }
            Ok(self
                .password
                .take()
                .map(|password| password.to_owned().into()))
        }

        async fn send_auth_ok(&mut self, _permit: AuthOkPermit) -> Result<(), WarpgateError> {
            self.seen.push("ok");
            Ok(())
        }

        async fn external_url(&mut self) -> Result<Url, WarpgateError> {
            Ok(Url::parse("https://warpgate.example.test")?)
        }

        async fn send_web_approval_prompt(
            &mut self,
            _url: &Url,
            _identification_string: &str,
        ) -> Result<bool, WarpgateError> {
            self.seen.push("web approval prompt");
            Ok(false)
        }

        async fn send_denied(&mut self) -> Result<(), WarpgateError> {
            self.seen.push("denied");
            Ok(())
        }
    }

    async fn db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    async fn user(
        db: &DatabaseConnection,
        username: &str,
        required: Option<CredentialKind>,
        allowed_ip_ranges: &[&str],
    ) {
        let id = UserId(Uuid::new_v4());
        let required = required.map(|kind| vec![kind]);
        User::ActiveModel {
            id: Set(id),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::to_value(UserRequireCredentialsPolicy {
                mysql: required.clone(),
                postgres: required,
                ..Default::default()
            })
            .unwrap()),
            allowed_ip_ranges: Set(if allowed_ip_ranges.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(allowed_ip_ranges)
            }),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(id),
            argon_hash: Set(hash_password("right")),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// What the client sees of a login, and whether it ended with an error.
    async fn login<const PROMPTS: bool>(
        services: &Services,
        username: &str,
        password: &'static str,
    ) -> (Vec<&'static str>, bool) {
        let mut client = Client::<PROMPTS> {
            password: Some(password),
            seen: vec![],
        };
        let result = run_db_authorization(
            &mut client,
            services,
            UserSessionId(Uuid::new_v4()),
            AuthSelector::User {
                username: username.to_owned(),
                target_name: "target".to_owned(),
            },
            "192.0.2.1".parse().unwrap(),
        )
        .await;
        assert!(!matches!(result, Ok(Some(_))), "{username} got in");
        (client.seen, result.is_err())
    }

    async fn attempts(db: &DatabaseConnection) -> u64 {
        FailedLoginAttempt::Entity::find().count(db).await.unwrap()
    }

    async fn the_refusal_is_sent<const PROMPTS: bool>(expected: &[&str]) {
        let db = db().await;
        user(&db, "alice", None, &[]).await;
        user(&db, "code-only", Some(CredentialKind::Totp), &[]).await;
        user(&db, "elsewhere", None, &["198.51.100.0/24"]).await;
        let services = test_services(&db).await;

        for (username, password, counted) in [
            ("alice", "wrong", 1),
            ("nobody", "wrong", 1),
            ("code-only", "right", 0),
            ("elsewhere", "right", 0),
        ] {
            let before = attempts(&db).await;
            let (seen, _) = login::<PROMPTS>(&services, username, password).await;
            assert_eq!(seen, expected, "{username}");
            assert_eq!(attempts(&db).await - before, counted, "{username}");
        }

        for _ in 0..50 {
            if services
                .login_protection
                .check_user_locked("alice")
                .await
                .unwrap()
                .is_some()
            {
                break;
            }
            // Each from another address, so that none is blocked
            let address = std::net::Ipv4Addr::from(rand::random::<u32>());
            services
                .login_protection
                .note_failed_login(address.into(), "alice", Protocol::Ssh, "password")
                .await;
        }
        let locked = services.login_protection.check_user_locked("alice").await;
        assert!(locked.unwrap().is_some());
        let (seen, _) = login::<PROMPTS>(&services, "alice", "right").await;
        assert_eq!(seen, expected, "a locked account");
    }

    #[tokio::test]
    async fn mysql_sends_the_refusal_before_the_connection_ends() {
        the_refusal_is_sent::<false>(&["denied"]).await;
    }

    #[tokio::test]
    async fn postgres_sends_the_refusal_before_the_connection_ends() {
        the_refusal_is_sent::<true>(&["password prompt", "denied"]).await;
    }

    async fn the_refusal_is_sent_without_a_count<const PROMPTS: bool>(expected: &[&str]) {
        let db = db().await;
        user(&db, "alice", None, &[]).await;
        let services = test_services(&db).await;
        db.execute_unprepared(
            "CREATE TRIGGER fail_count BEFORE INSERT ON failed_login_attempts \
             BEGIN SELECT RAISE(ABORT, 'not counted'); END",
        )
        .await
        .unwrap();
        for username in ["alice", "nobody"] {
            let (seen, failed) = login::<PROMPTS>(&services, username, "wrong").await;
            assert_eq!(seen, expected, "{username}");
            assert!(failed, "{username}: the error is not reported");
        }
    }

    #[tokio::test]
    async fn mysql_sends_the_refusal_when_an_attempt_is_not_counted() {
        the_refusal_is_sent_without_a_count::<false>(&["denied"]).await;
    }

    #[tokio::test]
    async fn postgres_sends_the_refusal_when_an_attempt_is_not_counted() {
        the_refusal_is_sent_without_a_count::<true>(&["password prompt", "denied"]).await;
    }

    /// The password is right, and another factor is missing that the protocol
    /// cannot ask for: no second password prompt.
    #[tokio::test]
    async fn the_password_is_asked_for_once() {
        let db = db().await;
        user(&db, "alice", None, &[]).await;
        User::Entity::update_many()
            .set(User::ActiveModel {
                credential_policy: Set(serde_json::to_value(UserRequireCredentialsPolicy {
                    postgres: Some(vec![CredentialKind::Password, CredentialKind::Totp]),
                    ..Default::default()
                })
                .unwrap()),
                ..Default::default()
            })
            .exec(&db)
            .await
            .unwrap();
        let services = test_services(&db).await;
        let (seen, _) = login::<true>(&services, "alice", "right").await;
        assert_eq!(seen, ["password prompt", "denied"]);
    }
}
