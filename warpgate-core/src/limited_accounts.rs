//! What the accounts limited by `http.access_role_name_prefixes` may not do on
//! the gateway, where more than the admin API needs the rule.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, ModelTrait, QueryFilter};
use warpgate_common::encryption::is_envelope;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{
    DatabaseTargetAuth, KubernetesTargetAuth, MaybeSecretRef, RdpTargetAuth, SSHTargetAuth,
    SshClientKeyId, SshTargetCertificateAuth, TargetId, TargetMySqlOptions, TargetOptions,
    TargetPostgresOptions, UserId, UserSessionId, VncTargetAuth, WarpgateError,
};
use warpgate_db_entities::{AdminRole, Target, User, UserSession};

use crate::Services;

/// A credential that a target's options name without containing it.
#[derive(PartialEq, Eq)]
pub enum GatewayCredential<'a> {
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
pub fn gateway_credential(
    options: &TargetOptions,
) -> Option<(&'static str, GatewayCredential<'_>)> {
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

/// `host` in one spelling: letter case, a final dot, brackets and the ways to
/// write an IP address do not tell two hosts apart. No name is looked up.
pub(crate) fn one_spelling(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or_else(|| host.strip_suffix('.').unwrap_or(host));
    host.parse::<IpAddr>().map_or_else(
        |_| host.to_lowercase(),
        |address| address.to_canonical().to_string(),
    )
}

/// An SSH target as far as it matters to the host keys it relies on.
struct SshHop {
    /// Its known host keys are not the account's to change.
    held: bool,
    address: Option<(String, i64)>,
    jump_host: Option<TargetId>,
}

impl SshHop {
    fn new(target: Target::Model, account: UserId) -> Self {
        let option = |name: &str| target.options.pointer(&format!("/ssh/{name}"));
        let address = option("host")
            .and_then(serde_json::Value::as_str)
            .map(one_spelling)
            .zip(option("port").map_or(Some(22), serde_json::Value::as_i64));
        let jump_host = option("jump_host")
            .and_then(|id| serde_json::from_value(id.clone()).ok())
            .flatten();
        let own = target.creator_user_id == Some(account);
        // Options that cannot be read may hold anything.
        let credential = serde_json::from_value::<TargetOptions>(target.options)
            .map_or(true, |options| gateway_credential(&options).is_some());
        Self {
            held: !own || credential,
            address,
            jump_host,
        }
    }
}

/// Whether the known host keys of `host` and `port` are out of reach for the
/// limited account `account`: a target that it did not create, or one with a
/// [`gateway_credential`], connects to that address or through a jump host
/// there.
pub async fn known_host_keys_held(
    db: &DatabaseConnection,
    account: UserId,
    host: &str,
    port: i32,
) -> Result<bool, WarpgateError> {
    let address = Some((one_spelling(host), i64::from(port)));
    let hops: HashMap<TargetId, SshHop> = Target::Entity::find()
        .filter(Target::Column::Kind.eq(Target::TargetKind::Ssh))
        .all(db)
        .await?
        .into_iter()
        .map(|target| (target.id, SshHop::new(target, account)))
        .collect();
    let mut seen = HashSet::new();
    let mut next: Vec<TargetId> = hops
        .iter()
        .filter(|(_, hop)| hop.held)
        .map(|(id, _)| *id)
        .collect();
    while let Some(id) = next.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(hop) = hops.get(&id) {
            if hop.address == address {
                return Ok(true);
            }
            next.extend(hop.jump_host);
        }
    }
    Ok(false)
}

/// Whether a host key that somebody accepts while connecting to the target
/// `target_id`, or through it, is stored as known. Not if a limited account
/// created the target and could not add the key itself
/// ([`known_host_keys_held`]), unless the session is of a user who may add any:
/// one with the configuration permission who is not limited.
pub async fn stores_accepted_host_key(
    services: &Services,
    session_id: UserSessionId,
    target_id: TargetId,
    host: &str,
    port: u16,
) -> Result<bool, WarpgateError> {
    let limited: Vec<String> = {
        let config = services.config.lock().await;
        let prefixes = &config.store.http.access_role_name_prefixes;
        prefixes.keys().cloned().collect()
    };
    if limited.is_empty() {
        return Ok(true);
    }
    let is_limited = |user: &User::Model| {
        limited
            .iter()
            .any(|name| username_eq_ci(name, &user.username))
    };
    let db = &services.db;
    let user = async |id: Option<UserId>| match id {
        Some(id) => User::Entity::find_by_id(id).one(db).await,
        None => Ok(None),
    };

    let creator = Target::Entity::find_by_id(target_id)
        .one(db)
        .await?
        .and_then(|target| target.creator_user_id);
    let Some(creator) = user(creator).await?.filter(is_limited) else {
        return Ok(true);
    };
    if !known_host_keys_held(db, creator.id, host, port.into()).await? {
        return Ok(true);
    }
    let session = UserSession::Entity::find_by_id(session_id).one(db).await?;
    let Some(caller) = user(session.and_then(|session| session.user_id)).await? else {
        return Ok(false);
    };
    Ok(!is_limited(&caller)
        && caller
            .find_related(AdminRole::Entity)
            .all(db)
            .await?
            .iter()
            .any(|role| role.config_edit))
}

#[cfg(test)]
mod tests {
    use super::one_spelling;

    #[test]
    fn unit_one_host_has_one_spelling() {
        for (spelling, host) in [
            ("VM-1.Internal", "vm-1.internal"),
            ("vm-1.internal.", "vm-1.internal"),
            ("10.0.0.1", "10.0.0.1"),
            ("::ffff:10.0.0.1", "10.0.0.1"),
            ("FD00:0:0::1", "fd00::1"),
            ("[fd00:0000::1]", "fd00::1"),
        ] {
            assert_eq!(one_spelling(spelling), host, "{spelling}");
        }
        assert_ne!(one_spelling("vm-1"), one_spelling("vm-1.internal"));
    }
}
