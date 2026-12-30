//! What a caller limited by `http.access_role_name_prefixes` may put in the
//! options of a target: nothing that stands for something stored on the
//! gateway, and no Unix socket, unless the target already has it and still
//! connects to the same place in the same way.

use std::collections::HashSet;

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use tracing::warn;
use warpgate_common::encryption::is_envelope;
use warpgate_common::{
    DatabaseTargetAuth, KubernetesTargetAuth, MaybeSecretRef, RdpTargetAuth, SSHTargetAuth,
    SshClientKeyId, SshTargetCertificateAuth, TargetId, TargetMySqlOptions, TargetOptions,
    TargetPostgresOptions, VncTargetAuth, WarpgateError,
};
use warpgate_db_entities::{SshClientKey, Target};

use super::AdminContext;
use super::common::caller_prefix;

/// A credential that the request names without containing it.
#[derive(PartialEq, Eq)]
enum GatewayCredential<'a> {
    /// A secret reference, or the encrypted form of a stored secret.
    Secret(&'a MaybeSecretRef),
    /// A stored SSH key.
    Key(SshClientKeyId),
    /// Certificates signed by a secret backend.
    Certificate(&'a SshTargetCertificateAuth),
    /// The gateway's own cloud identity.
    CloudIdentity,
}

/// The field `field` with what `slot` holds, unless that was typed in as plain
/// text.
fn secret<'a>(
    field: &'static str,
    slot: &'a MaybeSecretRef,
) -> Option<(&'static str, GatewayCredential<'a>)> {
    let typed_in = matches!(slot, MaybeSecretRef::Inline(v) if !is_envelope(v.stored_value()));
    (!typed_in).then_some((field, GatewayCredential::Secret(slot)))
}

/// The credential in `options` that comes from the gateway, with the name of
/// its field. A value typed in as plain text, no credential at all, and the
/// default SSH keys (no `key_id`) are none.
fn gateway_credential(options: &TargetOptions) -> Option<(&'static str, GatewayCredential<'_>)> {
    let cloud = Some(("auth.kind", GatewayCredential::CloudIdentity));
    match options {
        TargetOptions::Ssh(options) => match &options.auth {
            SSHTargetAuth::Password(auth) => secret("auth.password", &auth.password),
            SSHTargetAuth::PublicKey(auth) => auth
                .key_id
                .map(|id| ("auth.key_id", GatewayCredential::Key(id))),
            SSHTargetAuth::Certificate(auth) => {
                Some(("auth.backend", GatewayCredential::Certificate(auth)))
            }
            SSHTargetAuth::IamRole(_) => cloud,
        },
        TargetOptions::Http(_) => None,
        TargetOptions::Kubernetes(options) => match &options.auth {
            KubernetesTargetAuth::Token(auth) => secret("auth.token", &auth.token),
            KubernetesTargetAuth::Certificate(auth) => {
                secret("auth.private_key", &auth.private_key)
            }
            KubernetesTargetAuth::IamRole(_) => cloud,
        },
        TargetOptions::MySql(TargetMySqlOptions { auth, .. })
        | TargetOptions::Postgres(TargetPostgresOptions { auth, .. }) => match auth {
            DatabaseTargetAuth::Password(auth) => secret("auth.password", &auth.password),
            DatabaseTargetAuth::IamRole(_) => cloud,
        },
        TargetOptions::Vnc(options) => match &options.auth {
            VncTargetAuth::Password(auth) => secret("auth.password", &auth.password),
            VncTargetAuth::None(_) => None,
        },
        TargetOptions::Rdp(options) => {
            let RdpTargetAuth::Password(auth) = &options.auth;
            secret("auth.password", &auth.password)
        }
    }
}

/// The options that say nothing about where a target connects to, how the
/// connection is protected, what is sent over it, or whom it signs in as. Any other option counts as
/// part of the connection, one added later too. `allow_insecure_algos` only
/// repeats `crypto_level`.
const NOT_CONNECTION: &[&str] = &[
    "allow_insecure_algos",
    "auth",
    "compression",
    "default_database_name",
    "env",
    "external_host",
    "idle_timeout",
    "interactive_logon",
    "protocol_version",
    "public",
    "sign_out_return",
    "single_websocket",
];

/// The name of the first connection option that differs, if any.
fn changed_connection_option(
    before: &TargetOptions,
    after: &TargetOptions,
) -> Result<Option<String>, WarpgateError> {
    let options = |options: &TargetOptions| -> Result<_, WarpgateError> {
        // One entry, named after the protocol, that holds the options.
        Ok(match serde_json::to_value(options)? {
            serde_json::Value::Object(tagged) => tagged
                .into_iter()
                .next()
                .and_then(|(_, options)| options.as_object().cloned())
                .unwrap_or_default(),
            _ => serde_json::Map::new(),
        })
    };
    let (before, after) = (options(before)?, options(after)?);
    Ok(before
        .keys()
        .chain(after.keys())
        .find(|name| {
            !NOT_CONNECTION.contains(&name.as_str())
                && before.get(name.as_str()) != after.get(name.as_str())
        })
        .cloned())
}

fn refuse(admin: &AdminContext, action: &str, reason: String) -> WarpgateError {
    warn!(
        username = admin.auth.username().map_or_default(String::as_str),
        action, reason, "Refusing request: target options not available to a limited user"
    );
    WarpgateError::LimitedTargetOption(reason)
}

/// Holds the `options` a limited caller sends for a target to what it typed in
/// itself. A credential stored on the gateway is refused unless the target
/// being updated (`id`, `None` on create) already has it, and then stays only
/// while the connection is unchanged; so is a `unix_socket`. The default SSH
/// keys are refused while no key is marked as default, because every stored key
/// is offered then. Call it before writing; a target that does not exist is
/// left to the store. A caller who is not limited always passes.
pub(super) async fn require_limited_target_options(
    admin: &AdminContext,
    action: &str,
    id: Option<TargetId>,
    options: &TargetOptions,
) -> Result<(), WarpgateError> {
    if caller_prefix(admin).await.is_none() {
        return Ok(());
    }
    let stored = match id {
        None => None,
        Some(id) => match Target::Entity::find_by_id(id)
            .one(&admin.services().db)
            .await?
        {
            Some(target) => Some((id, serde_json::from_value(target.options)?)),
            None => return Ok(()),
        },
    };
    let changed = match &stored {
        Some((_, before)) => changed_connection_option(before, options)?,
        None => None,
    };

    if let Some((field, credential)) = gateway_credential(options) {
        let kept = stored
            .as_ref()
            .and_then(|(_, before)| gateway_credential(before))
            .is_some_and(|before| before == (field, credential));
        if !kept {
            return Err(refuse(
                admin,
                action,
                format!(
                    "`{field}`: this user cannot use a credential stored on the gateway that the target does not already have"
                ),
            ));
        }
        if let Some(changed) = &changed {
            return Err(refuse(
                admin,
                action,
                format!(
                    "`{changed}`: this user can only change it together with a new credential in `{field}`"
                ),
            ));
        }
    }

    if let TargetOptions::Ssh(ssh) = options
        && matches!(&ssh.auth, SSHTargetAuth::PublicKey(auth) if auth.key_id.is_none())
        && SshClientKey::Entity::find_default()
            .one(&admin.services().db)
            .await?
            .is_none()
    {
        return Err(refuse(
            admin,
            action,
            "`auth.key_id`: this user can only use the default SSH keys, and no key is marked as default"
                .into(),
        ));
    }

    if let TargetOptions::Http(http) = options
        && http.unix_socket.is_some()
    {
        let kept = matches!(
            &stored,
            Some((_, TargetOptions::Http(before))) if before.unix_socket == http.unix_socket
        );
        if !kept {
            return Err(refuse(
                admin,
                action,
                "`unix_socket`: this user cannot connect a target to a Unix socket".into(),
            ));
        }
        if let Some(changed) = &changed {
            return Err(refuse(
                admin,
                action,
                format!(
                    "`{changed}`: this user cannot change it on a target that connects to a Unix socket"
                ),
            ));
        }
    }

    // What connects through this target sends its credential where this one leads.
    if let (Some((id, TargetOptions::Ssh(_))), Some(changed)) = (&stored, &changed)
        && jump_host_of_gateway_credential(admin, *id).await?
    {
        return Err(refuse(
            admin,
            action,
            format!(
                "`{changed}`: this user cannot change it while a target with a stored credential connects through this one"
            ),
        ));
    }
    Ok(())
}

/// Whether an SSH target that holds a [`GatewayCredential`] connects through
/// the target `id`, directly or through further jump hosts.
async fn jump_host_of_gateway_credential(
    admin: &AdminContext,
    id: TargetId,
) -> Result<bool, WarpgateError> {
    let targets: Vec<_> = Target::Entity::find()
        .filter(Target::Column::Kind.eq(Target::TargetKind::Ssh))
        .all(&admin.services().db)
        .await?
        .into_iter()
        .filter_map(|target| Some((target.id, serde_json::from_value(target.options).ok()?)))
        .collect();
    let mut seen = HashSet::from([id]);
    let mut jump_hosts = vec![id];
    while let Some(jump_host) = jump_hosts.pop() {
        for (id, options) in &targets {
            let TargetOptions::Ssh(ssh) = options else {
                continue;
            };
            if ssh.jump_host != Some(jump_host) || !seen.insert(*id) {
                continue;
            }
            if gateway_credential(options).is_some() {
                return Ok(true);
            }
            jump_hosts.push(*id);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use poem::error::ResponseError;
    use poem::http::StatusCode;
    use poem_openapi::param::Path;
    use poem_openapi::payload::Json;
    use sea_orm::prelude::Expr;
    use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
    use serde_json::{Value, json};
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::RequestAuthorization;
    use warpgate_core::Services;
    use warpgate_core::resources::targets::TargetDataRequest;

    use super::*;
    use crate::api::targets::{CreateTargetResponse, DetailApi, ListApi, UpdateTargetResponse};
    use crate::api::test_support::{admin_as, insert_ssh_key, services, setup_db, user_token_for};

    const REFERENCE: &str = "secret://vault/kv/other#password";

    /// A stored secret as `GET` returns it: encrypted, `n` telling two apart.
    fn encrypted(n: u8) -> String {
        let value = format!(
            "wgenc:v1:abcdef12:{}",
            "QUJD".repeat(12) + &format!("QUJ{n}")
        );
        assert!(is_envelope(&value));
        value
    }

    fn request(options: Value) -> Json<TargetDataRequest> {
        Json(TargetDataRequest {
            name: format!("target-{}", Uuid::new_v4()),
            description: None,
            options: serde_json::from_value(options).unwrap(),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        })
    }

    struct Gateway {
        services: Services,
        limited: UserId,
    }

    impl Gateway {
        async fn new() -> Self {
            let db = setup_db().await;
            insert_ssh_key(&db, "default", true).await;
            insert_ssh_key(&db, "other", false).await;
            Self {
                services: services(&db, &[("svc", "team-a/")]).await,
                limited: UserId(Uuid::new_v4()),
            }
        }

        /// Marks every stored SSH key as a default one, or none.
        async fn mark_default_keys(&self, is_default: bool) {
            SshClientKey::Entity::update_many()
                .col_expr(SshClientKey::Column::IsDefault, Expr::value(is_default))
                .exec(&self.services.db)
                .await
                .unwrap();
        }

        fn limited(&self) -> RequestAuthorization {
            user_token_for("svc", self.limited)
        }

        /// The callers the limits do not apply to.
        fn unlimited(&self) -> [RequestAuthorization; 2] {
            [
                RequestAuthorization::AdminToken,
                user_token_for("root", UserId(Uuid::new_v4())),
            ]
        }

        async fn create(
            &self,
            auth: RequestAuthorization,
            options: Value,
        ) -> Result<TargetId, WarpgateError> {
            let admin = admin_as(&self.services, auth).await;
            match ListApi.api_create_target(admin, request(options)).await? {
                CreateTargetResponse::Created(Json(target)) => Ok(target.id),
                _ => panic!("target not created"),
            }
        }

        async fn update(
            &self,
            auth: RequestAuthorization,
            id: TargetId,
            options: Value,
        ) -> Result<(), WarpgateError> {
            let admin = admin_as(&self.services, auth).await;
            match DetailApi
                .api_update_target(admin, request(options), Path(id))
                .await?
            {
                UpdateTargetResponse::Ok(_) => Ok(()),
                _ => panic!("target not updated"),
            }
        }

        /// A target of the limited account whose options somebody else set.
        async fn own_target_with(&self, options: Value) -> TargetId {
            let id = self
                .create(RequestAuthorization::AdminToken, options)
                .await
                .unwrap();
            let mut target = Target::Entity::find_by_id(id)
                .one(&self.services.db)
                .await
                .unwrap()
                .unwrap()
                .into_active_model();
            target.creator_user_id = Set(Some(self.limited));
            target.update(&self.services.db).await.unwrap();
            id
        }
    }

    /// The answer is a 403 whose text starts with the name of the field.
    #[track_caller]
    fn assert_refused<T>(result: Result<T, WarpgateError>, field: &str, what: &Value) {
        match result {
            Err(err @ WarpgateError::LimitedTargetOption(_)) => {
                assert_eq!(err.status(), StatusCode::FORBIDDEN);
                assert!(
                    err.to_string().starts_with(&format!("`{field}`: ")),
                    "{what}: {err}"
                );
            }
            Err(err) => panic!("{what}: {err}"),
            Ok(_) => panic!("{what}: not refused"),
        }
    }

    /// Every way a target can use a credential of the gateway: the field that
    /// holds it, and the options.
    fn gateway_credentials() -> Vec<(&'static str, Value)> {
        let mut all = vec![
            (
                "auth.key_id",
                json!({"ssh": {"host": "h", "auth": {"kind": "publickey", "key_id": Uuid::new_v4()}}}),
            ),
            (
                "auth.backend",
                json!({"ssh": {"host": "h", "auth": {"kind": "certificate", "backend": "vault", "role": "r"}}}),
            ),
        ];
        for secret in [REFERENCE.to_owned(), encrypted(1)] {
            let password = json!({"kind": "password", "password": secret});
            for protocol in ["ssh", "mysql", "postgres", "vnc", "rdp"] {
                all.push((
                    "auth.password",
                    json!({protocol: {"host": "h", "auth": password}}),
                ));
            }
            all.push((
                "auth.token",
                json!({"kubernetes": {"cluster_url": "https://h", "auth": {"kind": "token", "token": secret}}}),
            ));
            all.push((
                "auth.private_key",
                json!({"kubernetes": {"cluster_url": "https://h", "auth": {
                    "kind": "certificate", "certificate": "c", "private_key": secret
                }}}),
            ));
        }
        for (protocol, address) in [
            ("ssh", "host"),
            ("mysql", "host"),
            ("postgres", "host"),
            ("kubernetes", "cluster_url"),
        ] {
            all.push((
                "auth.kind",
                json!({protocol: {address: "https://h", "auth": {"kind": "iam_role"}}}),
            ));
        }
        all
    }

    fn with(options: &Value, name: &str, value: Value) -> Value {
        let mut options = options.clone();
        let (_, fields) = options.as_object_mut().unwrap().iter_mut().next().unwrap();
        fields[name] = value;
        options
    }

    /// The same target signing in with a credential the caller typed in.
    fn typed_in(options: &Value) -> Value {
        let auth = if options.get("kubernetes").is_some() {
            json!({"kind": "token", "token": "typed in"})
        } else {
            json!({"kind": "password", "password": "typed in"})
        };
        with(options, "auth", auth)
    }

    #[tokio::test]
    async fn a_limited_user_cannot_give_a_target_a_credential_of_the_gateway() {
        let gateway = Gateway::new().await;
        for (field, options) in gateway_credentials() {
            assert_refused(
                gateway.create(gateway.limited(), options.clone()).await,
                field,
                &options,
            );
            let own = gateway
                .create(gateway.limited(), typed_in(&options))
                .await
                .unwrap();
            assert_refused(
                gateway
                    .update(gateway.limited(), own, options.clone())
                    .await,
                field,
                &options,
            );
            for auth in gateway.unlimited() {
                gateway.create(auth.clone(), options.clone()).await.unwrap();
                gateway.update(auth, own, options.clone()).await.unwrap();
            }
        }

        // Another one than the target has is refused as well.
        for (first, second) in [
            (encrypted(1), encrypted(2)),
            (REFERENCE.into(), "secret://vault/kv/more#password".into()),
        ] {
            let options = |password| json!({"ssh": {"host": "h", "auth": {"kind": "password", "password": password}}});
            let own = gateway.own_target_with(options(first)).await;
            let other = options(second);
            assert_refused(
                gateway.update(gateway.limited(), own, other.clone()).await,
                "auth.password",
                &other,
            );
        }
    }

    #[tokio::test]
    async fn a_limited_user_keeps_a_stored_credential_only_with_its_connection() {
        let gateway = Gateway::new().await;
        for (_, options) in gateway_credentials() {
            let own = gateway.own_target_with(options.clone()).await;
            gateway
                .update(gateway.limited(), own, options.clone())
                .await
                .unwrap();

            let protocol = options.as_object().unwrap().keys().next().unwrap().as_str();
            let no_verify = json!({"mode": "preferred", "verify": false});
            let mut changes = match protocol {
                "kubernetes" => vec![
                    ("cluster_url", json!("https://elsewhere")),
                    ("tls", no_verify),
                    ("impersonation", json!("allow_all")),
                ],
                _ => vec![("host", json!("elsewhere")), ("port", json!(4))],
            };
            changes.extend(match protocol {
                "ssh" => vec![
                    ("username", json!("other")),
                    ("crypto_level", json!("allow_legacy")),
                ],
                "mysql" | "postgres" => vec![
                    ("username", json!("other")),
                    ("tls", json!({"mode": "preferred", "verify": false})),
                ],
                "rdp" => vec![
                    ("username", json!("other")),
                    ("domain", json!("other")),
                    ("kdc_url", json!("tcp://elsewhere:88")),
                    ("verify_tls", json!(true)),
                    ("tls_security", json!("tls_1_0_unsafe")),
                ],
                _ => vec![],
            });
            if protocol == "ssh" {
                let jump = gateway
                    .create(gateway.limited(), json!({"ssh": {"host": "j"}}))
                    .await
                    .unwrap();
                changes.push(("jump_host", json!(jump)));
            }
            for (name, value) in changes {
                let changed = with(&options, name, value);
                assert_refused(
                    gateway
                        .update(gateway.limited(), own, changed.clone())
                        .await,
                    name,
                    &changed,
                );
                for auth in gateway.unlimited() {
                    let id = gateway.create(auth.clone(), options.clone()).await.unwrap();
                    gateway.update(auth, id, changed.clone()).await.unwrap();
                }
                // With a credential of its own the change is the caller's to make.
                let id = gateway.own_target_with(options.clone()).await;
                gateway
                    .update(gateway.limited(), id, typed_in(&changed))
                    .await
                    .unwrap();
            }
        }

        // Options that are not about the connection can change.
        let password = json!({"kind": "password", "password": REFERENCE});
        let options = json!({"postgres": {"host": "h", "auth": password}});
        let own = gateway.own_target_with(options.clone()).await;
        gateway
            .update(
                gateway.limited(),
                own,
                with(&options, "default_database_name", json!("app")),
            )
            .await
            .unwrap();
    }

    /// A jump host leads the targets behind it: it cannot be moved while one of
    /// them, however far behind, holds a stored credential.
    #[tokio::test]
    async fn a_limited_user_cannot_move_a_jump_host_of_a_stored_credential() {
        let gateway = Gateway::new().await;
        let ssh = |host: &str, jump_host: Option<TargetId>, password: &str| {
            json!({"ssh": {"host": host, "jump_host": jump_host,
                "auth": {"kind": "password", "password": password}}})
        };
        // With the default keys: a password would be stored encrypted when the
        // gateway has an encryption key, and then counts itself.
        let default_keys = |host: &str, jump_host: Option<TargetId>| json!({"ssh": {"host": host, "jump_host": jump_host}});
        let first = gateway
            .create(gateway.limited(), default_keys("first", None))
            .await
            .unwrap();
        let second = gateway
            .create(gateway.limited(), default_keys("second", Some(first)))
            .await
            .unwrap();
        gateway
            .update(gateway.limited(), first, default_keys("moved", None))
            .await
            .unwrap();

        gateway
            .own_target_with(ssh("third", Some(second), REFERENCE))
            .await;
        let moved = ssh("elsewhere", None, "typed in");
        assert_refused(
            gateway
                .update(gateway.limited(), first, moved.clone())
                .await,
            "host",
            &moved,
        );
        // Its own credential can still be renewed.
        gateway
            .update(gateway.limited(), first, ssh("moved", None, "new"))
            .await
            .unwrap();
        for auth in gateway.unlimited() {
            gateway.update(auth, first, moved.clone()).await.unwrap();
        }
    }

    /// A password the caller typed in itself counts once it is stored encrypted.
    /// The target behind the jump host then has to be taken off it first.
    #[tokio::test]
    async fn a_jump_host_of_an_encrypted_password_moves_after_the_target_behind_it() {
        let gateway = Gateway::new().await;
        let jump = |host: &str| json!({"ssh": {"host": host}});
        let behind = |jump_host: Option<TargetId>, password: &str| {
            json!({"ssh": {"host": "h", "jump_host": jump_host,
                "auth": {"kind": "password", "password": password}}})
        };
        let first = gateway
            .create(gateway.limited(), jump("first"))
            .await
            .unwrap();
        let second = gateway
            .own_target_with(behind(Some(first), &encrypted(1)))
            .await;

        let moved = jump("moved");
        assert_refused(
            gateway
                .update(gateway.limited(), first, moved.clone())
                .await,
            "host",
            &moved,
        );
        let detached = behind(None, &encrypted(1));
        assert_refused(
            gateway
                .update(gateway.limited(), second, detached.clone())
                .await,
            "jump_host",
            &detached,
        );

        for (id, options) in [
            (second, behind(None, "typed in")),
            (first, moved),
            (second, behind(Some(first), "typed in")),
        ] {
            gateway
                .update(gateway.limited(), id, options)
                .await
                .unwrap();
        }
    }

    /// Without a default key every stored key is offered to a target that names
    /// none, so a limited caller cannot write such a target then.
    #[tokio::test]
    async fn a_limited_user_uses_the_default_keys_only_while_there_are_some() {
        let gateway = Gateway::new().await;
        let default_keys = json!({"ssh": {"host": "h", "auth": {"kind": "publickey"}}});
        let password = typed_in(&default_keys);
        let own = gateway
            .create(gateway.limited(), default_keys.clone())
            .await
            .unwrap();
        gateway
            .update(gateway.limited(), own, default_keys.clone())
            .await
            .unwrap();

        gateway.mark_default_keys(false).await;
        assert_refused(
            gateway
                .create(gateway.limited(), default_keys.clone())
                .await,
            "auth.key_id",
            &default_keys,
        );
        assert_refused(
            gateway
                .update(gateway.limited(), own, default_keys.clone())
                .await,
            "auth.key_id",
            &default_keys,
        );
        gateway
            .create(gateway.limited(), password.clone())
            .await
            .unwrap();
        gateway
            .update(gateway.limited(), own, password)
            .await
            .unwrap();
        for auth in gateway.unlimited() {
            gateway
                .create(auth.clone(), default_keys.clone())
                .await
                .unwrap();
            gateway
                .update(auth, own, default_keys.clone())
                .await
                .unwrap();
        }
    }

    /// A limited caller sets no Unix socket, and leaves a target that has one
    /// from somebody else connected as it is.
    #[tokio::test]
    async fn a_limited_user_cannot_connect_a_target_to_a_unix_socket() {
        let gateway = Gateway::new().await;
        gateway
            .services
            .config
            .lock()
            .await
            .store
            .http
            .plain_http_on_loopback = true;
        let plain = json!({"http": {"url": "http://app.local"}});
        let socket = with(&plain, "unix_socket", json!("/run/app/app.sock"));

        assert_refused(
            gateway.create(gateway.limited(), socket.clone()).await,
            "unix_socket",
            &socket,
        );
        let own = gateway
            .create(gateway.limited(), plain.clone())
            .await
            .unwrap();
        assert_refused(
            gateway.update(gateway.limited(), own, socket.clone()).await,
            "unix_socket",
            &socket,
        );
        for auth in gateway.unlimited() {
            gateway.create(auth.clone(), socket.clone()).await.unwrap();
            gateway.update(auth, own, socket.clone()).await.unwrap();
        }

        // Now it has one: it stays with the connection as it is.
        gateway
            .update(
                gateway.limited(),
                own,
                with(&socket, "external_host", json!("app.example.com")),
            )
            .await
            .unwrap();
        for (name, value) in [
            ("unix_socket", json!("/run/other/other.sock")),
            ("url", json!("http://elsewhere.local")),
            ("tls", json!({"mode": "preferred", "verify": false})),
            ("headers", json!({"x-user": "somebody"})),
            ("path_allowlist", json!(["/"])),
            ("websocket_paths", json!(["/ws"])),
            ("signed_statement", json!(true)),
        ] {
            let changed = with(&socket, name, value);
            assert_refused(
                gateway
                    .update(gateway.limited(), own, changed.clone())
                    .await,
                name,
                &changed,
            );
            for auth in gateway.unlimited() {
                let id = gateway.create(auth.clone(), socket.clone()).await.unwrap();
                gateway.update(auth, id, changed.clone()).await.unwrap();
            }
        }
        gateway.update(gateway.limited(), own, plain).await.unwrap();
    }
}
