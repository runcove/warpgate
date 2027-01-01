mod defaults;
mod host_binding;
mod specific_target;
mod target;
mod warnings;

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::time::Duration;

use defaults::{
    _default_audit_retention, _default_cookie_max_age, _default_database_url, _default_false,
    _default_http_listen, _default_kubernetes_listen, _default_mysql_advertised_version,
    _default_mysql_listen, _default_postgres_listen, _default_rdp_listen, _default_recordings_path,
    _default_retention, _default_session_lifetime, _default_session_max_age,
    _default_ssh_channel_stall_timeout, _default_ssh_inactivity_timeout, _default_ssh_listen,
    _default_ssh_target_handshake_timeout, _default_vnc_listen, _default_web_auth_wait_timeout,
};
pub use host_binding::*;
use poem::http::uri::Authority;
use poem_openapi::{Object, Union};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use specific_target::*;
pub use target::*;
use url::Url;
use uuid::Uuid;
pub use warnings::{clear_config_warnings, emit_config_warning, emit_runtime_warning, warnings};
use warpgate_sso::SsoProviderConfig;
use warpgate_tls::IntoTlsCertificateRelativePaths;

use crate::auth::CredentialKind;
use crate::helpers::hash::hash_password;
use crate::helpers::ipnet::WarpgateIpNet;
use crate::helpers::otp::OtpSecretKey;
use crate::{
    GlobalParams, ListenEndpoint, ListenEndpointOrList, ProviderId, RoleId, Secret, UserId,
};

#[derive(Debug, Clone, PartialEq, Eq, Union)]
#[oai(discriminator_name = "kind", one_of)]
pub enum UserAuthCredential {
    Password(UserPasswordCredential),
    PublicKey(UserPublicKeyCredential),
    Certificate(UserCertificateCredential),
    Totp(UserTotpCredential),
    Sso(UserSsoCredential),
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPasswordCredential {
    pub hash: Secret<String>,
}

impl UserPasswordCredential {
    pub fn from_password(password: &Secret<String>) -> Self {
        Self {
            hash: Secret::new(hash_password(password.expose_secret())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPublicKeyCredential {
    pub key: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserCertificateCredential {
    pub certificate_pem: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserTotpCredential {
    pub key: OtpSecretKey,
}
#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserSsoCredential {
    pub provider: Option<String>,
    pub email: Option<String>,
    /// The IdP's `sub` claim, matched when the provider has `match_by: subject`
    pub subject: Option<String>,
}

impl UserAuthCredential {
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::PublicKey(_) => CredentialKind::PublicKey,
            Self::Certificate(_) => CredentialKind::Certificate,
            Self::Totp(_) => CredentialKind::Totp,
            Self::Sso(_) => CredentialKind::Sso,
        }
    }
}

/// Coerce [] to None
#[allow(clippy::ref_option)] // serde's skip_serializing_if signature
fn credential_entry_is_unset(entry: &Option<Vec<CredentialKind>>) -> bool {
    entry.as_ref().is_none_or(Vec::is_empty)
}

#[derive(Debug, Deserialize, Serialize, Clone, Object, Default)]
pub struct UserRequireCredentialsPolicy {
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub http: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub kubernetes: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub ssh: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub mysql: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub postgres: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub vnc: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub rdp: Option<Vec<CredentialKind>>,
}

impl UserRequireCredentialsPolicy {
    #[must_use]
    pub fn upgrade_to_otp(&self, with_existing_credentials: &[UserAuthCredential]) -> Self {
        let mut copy = self.clone();

        if let Some(policy) = &mut copy.http
            && !policy.is_empty()
        {
            if !policy.contains(&CredentialKind::Totp) {
                policy.push(CredentialKind::Totp);
            }
        } else {
            // Upgrade to OTP only if there is a password credential
            let mut kinds = vec![];
            if with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password)
            {
                kinds.push(CredentialKind::Password);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.http = Some(kinds);
            }
        }

        if let Some(policy) = &mut copy.ssh
            && !policy.is_empty()
        {
            if !policy.contains(&CredentialKind::Totp) {
                policy.push(CredentialKind::Totp);
            }
        } else {
            // Upgrade to OTP only if there is a password or public key credential
            let has_password = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password);
            let has_pubkey = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::PublicKey);
            let mut kinds = vec![];
            if has_password {
                kinds.push(CredentialKind::Password);
            } else if has_pubkey {
                kinds.push(CredentialKind::PublicKey);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.ssh = Some(kinds);
            }
        }
        copy
    }
}

#[derive(Debug, Clone, Object)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub description: String,
    pub credential_policy: Option<UserRequireCredentialsPolicy>,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub ldap_server_id: Option<Uuid>,
    pub allowed_ip_ranges: Option<Vec<WarpgateIpNet>>,
}

#[derive(Debug, Clone, Object)]
pub struct UserDetails {
    pub inner: User,
    pub credentials: Vec<UserAuthCredential>,
    pub roles: Vec<String>,
}

impl Deref for UserDetails {
    type Target = User;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Object)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub description: String,
    pub is_default: bool,
    pub provider: Option<ProviderId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct AdminRole {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub builtin: bool,

    pub targets_create: bool,
    pub targets_edit: bool,
    pub targets_delete: bool,

    pub users_create: bool,
    pub users_edit: bool,
    pub users_delete: bool,

    pub access_roles_create: bool,
    pub access_roles_edit: bool,
    pub access_roles_delete: bool,
    pub access_roles_assign: bool,

    pub sessions_view: bool,
    pub sessions_terminate: bool,
    pub approve_sessions: bool,

    pub recordings_view: bool,

    pub tickets_create: bool,
    pub tickets_delete: bool,

    pub config_edit: bool,

    pub admin_roles_manage: bool,

    pub ticket_requests_manage: bool,

    pub gitops_manage: bool,

    pub ssh_keys_create: bool,
    pub ssh_keys_edit: bool,
    pub ssh_keys_delete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema, strum::EnumIter)]
#[serde(rename_all = "snake_case")]
pub enum AdminPermission {
    TargetsCreate,
    TargetsEdit,
    TargetsDelete,
    UsersCreate,
    UsersEdit,
    UsersDelete,
    AccessRolesCreate,
    AccessRolesEdit,
    AccessRolesDelete,
    AccessRolesAssign,
    SessionsView,
    SessionsTerminate,
    ApproveSessions,
    RecordingsView,
    TicketsCreate,
    TicketsDelete,
    ConfigEdit,
    AdminRolesManage,
    TicketRequestsManage,
    GitopsManage,
    SshKeysCreate,
    SshKeysEdit,
    SshKeysDelete,
}

impl AdminRole {
    pub const fn has_permission(&self, perm: AdminPermission) -> bool {
        match perm {
            AdminPermission::TargetsCreate => self.targets_create,
            AdminPermission::TargetsEdit => self.targets_edit,
            AdminPermission::TargetsDelete => self.targets_delete,
            AdminPermission::UsersCreate => self.users_create,
            AdminPermission::UsersEdit => self.users_edit,
            AdminPermission::UsersDelete => self.users_delete,
            AdminPermission::AccessRolesCreate => self.access_roles_create,
            AdminPermission::AccessRolesEdit => self.access_roles_edit,
            AdminPermission::AccessRolesDelete => self.access_roles_delete,
            AdminPermission::AccessRolesAssign => self.access_roles_assign,
            AdminPermission::SessionsView => self.sessions_view,
            AdminPermission::SessionsTerminate => self.sessions_terminate,
            AdminPermission::ApproveSessions => self.approve_sessions,
            AdminPermission::RecordingsView => self.recordings_view,
            AdminPermission::TicketsCreate => self.tickets_create,
            AdminPermission::TicketsDelete => self.tickets_delete,
            AdminPermission::ConfigEdit => self.config_edit,
            AdminPermission::AdminRolesManage => self.admin_roles_manage,
            AdminPermission::TicketRequestsManage => self.ticket_requests_manage,
            AdminPermission::GitopsManage => self.gitops_manage,
            AdminPermission::SshKeysCreate => self.ssh_keys_create,
            AdminPermission::SshKeysEdit => self.ssh_keys_edit,
            AdminPermission::SshKeysDelete => self.ssh_keys_delete,
        }
    }
}

use strum::IntoEnumIterator;

impl AdminPermission {
    /// The bit this permission occupies in an [`AdminPermissionSet`].
    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// The set of admin permissions a principal holds, folded from their assigned roles once so
/// every consumer — the endpoint gate, the "is this an admin?" checks, and the UI
/// serialization — reads one value instead of re-deriving the model three different ways.
///
/// An administrator is a principal holding at least one permission: a role that grants nothing
/// confers no admin standing (there is no such thing as a permissionless admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminPermissionSet(u32);

impl AdminPermissionSet {
    /// No permissions — the principal is not an administrator.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Every permission, e.g. for an admin token.
    #[must_use]
    pub fn all() -> Self {
        Self(AdminPermission::iter().fold(0, |bits, perm| bits | perm.bit()))
    }

    /// The union of the permissions granted by `roles`.
    #[must_use]
    pub fn from_roles(roles: impl IntoIterator<Item = AdminRole>) -> Self {
        let mut bits = 0;
        for role in roles {
            for perm in AdminPermission::iter() {
                if role.has_permission(perm) {
                    bits |= perm.bit();
                }
            }
        }
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, perm: AdminPermission) -> bool {
        self.0 & perm.bit() != 0
    }

    /// Every permission in `other` is also in `self`.
    #[must_use]
    pub const fn is_superset_of(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// What a user API token may do in the admin API unless its user is listed in
    /// `http.api_token_service_users`: the read-only views.
    #[must_use]
    pub const fn token_subset() -> Self {
        Self(AdminPermission::SessionsView.bit() | AdminPermission::RecordingsView.bit())
    }

    /// What a user listed in `http.access_role_name_prefixes` may hold, whatever
    /// its admin roles grant: managing targets, users, access roles and tickets,
    /// each further limited by the prefix rules, and viewing and closing the
    /// sessions on targets it created. Never configuration, admin roles,
    /// session approval, ticket requests, or the recording views.
    #[must_use]
    pub const fn limited_subset() -> Self {
        Self(
            AdminPermission::TargetsCreate.bit()
                | AdminPermission::TargetsEdit.bit()
                | AdminPermission::TargetsDelete.bit()
                | AdminPermission::UsersCreate.bit()
                | AdminPermission::UsersEdit.bit()
                | AdminPermission::UsersDelete.bit()
                | AdminPermission::AccessRolesCreate.bit()
                | AdminPermission::AccessRolesEdit.bit()
                | AdminPermission::AccessRolesDelete.bit()
                | AdminPermission::AccessRolesAssign.bit()
                | AdminPermission::TicketsCreate.bit()
                | AdminPermission::TicketsDelete.bit()
                | AdminPermission::SessionsView.bit()
                | AdminPermission::SessionsTerminate.bit(),
        )
    }

    /// The permissions in both `self` and `other`.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Holding any permission at all makes the principal an administrator.
    #[must_use]
    pub const fn is_admin(self) -> bool {
        self.0 != 0
    }
}

#[cfg(test)]
mod admin_permission_set_tests {
    use strum::IntoEnumIterator;
    use uuid::Uuid;

    use super::{AdminPermission, AdminPermissionSet, AdminRole};

    #[test]
    fn token_subset_is_read_only() {
        let subset = AdminPermissionSet::token_subset();
        for perm in AdminPermission::iter() {
            let read_only = matches!(
                perm,
                AdminPermission::SessionsView | AdminPermission::RecordingsView
            );
            assert_eq!(subset.contains(perm), read_only, "{perm:?}");
        }
        assert!(AdminPermissionSet::all().is_superset_of(subset));
        assert_eq!(AdminPermissionSet::all().intersection(subset), subset);
        assert_eq!(
            AdminPermissionSet::none().intersection(subset),
            AdminPermissionSet::none()
        );
    }

    fn empty_role() -> AdminRole {
        AdminRole {
            id: Uuid::nil(),
            name: String::new(),
            description: String::new(),
            builtin: false,
            targets_create: false,
            targets_edit: false,
            targets_delete: false,
            users_create: false,
            users_edit: false,
            users_delete: false,
            access_roles_create: false,
            access_roles_edit: false,
            access_roles_delete: false,
            access_roles_assign: false,
            sessions_view: false,
            sessions_terminate: false,
            approve_sessions: false,
            recordings_view: false,
            tickets_create: false,
            tickets_delete: false,
            config_edit: false,
            admin_roles_manage: false,
            ticket_requests_manage: false,
            gitops_manage: false,
            ssh_keys_create: false,
            ssh_keys_edit: false,
            ssh_keys_delete: false,
        }
    }

    #[test]
    fn empty_is_not_admin() {
        let set = AdminPermissionSet::from_roles([]);
        assert_eq!(set, AdminPermissionSet::none());
        assert!(!set.is_admin());
        assert!(!set.contains(AdminPermission::ConfigEdit));
    }

    #[test]
    fn unions_roles_and_reports_admin() {
        let mut a = empty_role();
        a.targets_create = true;
        let mut b = empty_role();
        b.config_edit = true;
        let set = AdminPermissionSet::from_roles([a, b]);
        assert!(set.is_admin());
        assert!(set.contains(AdminPermission::TargetsCreate));
        assert!(set.contains(AdminPermission::ConfigEdit));
        assert!(!set.contains(AdminPermission::UsersDelete));
    }

    #[test]
    fn superset_requires_every_permission() {
        let mut narrow = empty_role();
        narrow.users_edit = true;
        let mut broad = narrow.clone();
        broad.config_edit = true;
        let narrow = AdminPermissionSet::from_roles([narrow]);
        let broad = AdminPermissionSet::from_roles([broad]);
        assert!(broad.is_superset_of(narrow));
        assert!(!narrow.is_superset_of(broad));
        assert!(narrow.is_superset_of(narrow));
        assert!(narrow.is_superset_of(AdminPermissionSet::none()));
    }

    #[test]
    fn role_granting_nothing_is_not_admin() {
        let set = AdminPermissionSet::from_roles([empty_role()]);
        assert!(!set.is_admin());
        assert_eq!(set, AdminPermissionSet::none());
    }
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq, Copy, JsonSchema, clap::ValueEnum,
)]
pub enum SshHostKeyVerificationMode {
    #[serde(rename = "prompt")]
    #[default]
    Prompt,
    #[serde(rename = "auto_accept")]
    AutoAccept,
    #[serde(rename = "auto_reject")]
    AutoReject,
    #[serde(rename = "ignore")]
    Ignore,
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SshConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_ssh_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// Legacy directory for the SSH host keys (`host-ed25519`, `host-rsa`).
    /// If set, key files are re-imported into the database, after which the option can be removed from the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,

    /// Only seeds the `ssh_host_key_verification` parameter when the database
    /// row is first created; the admin UI owns the setting afterwards.
    #[serde(default)]
    pub host_key_verification: SshHostKeyVerificationMode,

    #[serde(default = "_default_ssh_inactivity_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub inactivity_timeout: Duration,

    /// Deprecated and unused: still accepted, so existing configurations load,
    /// but it has no effect. A channel whose target does not take its input
    /// is no longer closed after a timeout: Warpgate gives a channel's SSH
    /// window back to the client only once the target has taken the input, so
    /// the client waits on that channel alone and the connection's other
    /// channels carry on.
    #[serde(
        default = "_default_ssh_channel_stall_timeout",
        with = "humantime_serde"
    )]
    #[schemars(with = "String")]
    #[deprecated = "unused: each channel is held back by its SSH window instead"]
    pub channel_stall_timeout: Duration,

    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub keepalive_interval: Option<Duration>,

    /// Deadline for a target to accept the connection and complete key exchange.
    /// Covers the TCP connect (or the direct-tcpip hop through a jump host) and the
    /// SSH handshake, but not authentication. Set to `0s` to wait forever.
    #[serde(
        default = "_default_ssh_target_handshake_timeout",
        with = "humantime_serde"
    )]
    #[schemars(with = "String")]
    pub target_handshake_timeout: Duration,

    /// Complete the SSH browser-approval round without a `Press Enter` prompt,
    /// by polling the auth state across zero-prompt keyboard-interactive rounds.
    #[serde(default)]
    pub web_auth_auto_continue: bool,

    /// How long one connection may keep polling for a browser approval before
    /// the attempt is rejected.
    #[serde(default = "_default_web_auth_wait_timeout", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub web_auth_wait_timeout: Duration,

    /// The target a user reaches when their SSH username names none
    /// (`ssh user@warpgate`). They need access to it like to any other. Unset
    /// or empty, they get the target menu.
    #[serde(default)]
    pub default_target: Option<String>,
}

impl Default for SshConfig {
    // `channel_stall_timeout` is deprecated, but still has its default.
    #[allow(deprecated)]
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_ssh_listen(),
            proxy_protocol: false,
            keys: None,
            host_key_verification: <_>::default(),
            external_port: None,
            external_host: None,
            inactivity_timeout: _default_ssh_inactivity_timeout(),
            channel_stall_timeout: _default_ssh_channel_stall_timeout(),
            keepalive_interval: None,
            target_handshake_timeout: _default_ssh_target_handshake_timeout(),
            web_auth_auto_continue: false,
            web_auth_wait_timeout: _default_web_auth_wait_timeout(),
            default_target: None,
        }
    }
}

impl SshConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }

    pub fn keys_path(&self, params: &GlobalParams) -> PathBuf {
        params
            .paths_relative_to()
            .join(self.keys.as_deref().unwrap_or("./data/keys"))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SniCertificateConfig {
    pub certificate: String,
    pub key: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct HttpConfig {
    /// Usernames whose API tokens keep the user's full admin permissions.
    /// Empty by default: the admin API treats every other user's API token as
    /// read-only (sessions and recordings views), whatever admin roles the
    /// user holds, while the user's own web session keeps them. Names are
    /// matched exactly, with case. The check is made on each request from the
    /// token's user, so renaming or deleting the user ends the exemption, and
    /// renaming a user into a listed name grants it (an admin with UsersEdit
    /// can already do as much as such a token).
    /// A token, listed or not, never changes its own user's account (credentials,
    /// roles, the user record) and never uses the self-service ticket and login
    /// approval endpoints. A listed user should have no password, OTP or SSO
    /// credential; start-up warns when it has one.
    #[serde(default)]
    pub api_token_service_users: Vec<String>,

    /// Limits named users to access roles whose names start with a prefix.
    /// Maps a username to one prefix. Empty by default: no user is limited.
    /// Usernames are matched ignoring case, like account names everywhere
    /// else; the prefix is matched exactly, with case. A listed user, signed
    /// in with a web session or an API token (the admin token is never
    /// limited), is held to these rules:
    ///
    /// - It can create, rename, edit, delete, assign and unassign access roles,
    ///   and add them to or remove them from targets, only when every role the
    ///   request touches (the current and the new name, on a rename) has a name
    ///   that starts with its prefix.
    /// - Deleting another user's public key credential is allowed when the
    ///   user passes the role rule (no admin role, at least one access role
    ///   that is not revoked, and every such role starts with the prefix), or
    ///   is one it created that holds no admin role and no role outside the
    ///   prefix that is not revoked.
    /// - Deleting a user needs a user it created that holds no admin role and
    ///   no role outside the prefix that is not revoked.
    /// - Adding an access role to another user, changing one (its expiry, or
    ///   clearing its revocation) and revoking one reach only roles that start
    ///   with the prefix, whatever other access roles the user holds. The user
    ///   must hold no admin role. So two listed users can share a user, and
    ///   each can take its own role back and give it again. An expiry that
    ///   has passed is refused. Revoking also needs a user that holds an
    ///   access role that is not revoked, or one it created.
    /// - Setting or replacing a password, adding a public key, OTP, single
    ///   sign-on or certificate credential, deleting or changing any other
    ///   credential, editing or renaming a user, and the LDAP link calls need
    ///   a user it created, and the role rule on top. Its own account is not
    ///   covered by either rule, except that it cannot rename itself.
    /// - A user it creates, or imports from LDAP, gets only the default roles
    ///   inside its prefix. It cannot make a role a default role or stop it
    ///   being one.
    /// - It cannot manage admin roles or assign them, or unlock a locked user.
    /// - It can create, rename and delete target groups, and read them, only
    ///   when their names start with its prefix; a target's group can be set
    ///   to such a group or to none.
    /// - Each target and each user records the user that created it, in a
    ///   column that is not part of any API payload. Existing rows have no
    ///   creator and there is no backfill; the admin token and config sync
    ///   leave it empty. The user may edit, delete, attach roles to, read the
    ///   host keys of, issue tickets for and resolve ticket requests and
    ///   session approvals on only the targets it created (a session approval
    ///   for all targets is refused), and list only those. A target or user
    ///   with no creator is not owned by any listed user.
    /// - It can list and read the user sessions that have a target session on
    ///   a target it created (other targets of the same session are left out),
    ///   and those with no target session whose user holds a role inside its
    ///   prefix that is not revoked. Other sessions are not found when read
    ///   and not listed; the total counts the listed ones. It can close the
    ///   listed ones, except one that is also on a target it did not create.
    ///   `GET /hidden-sessions` tells it whether a user has open sessions it
    ///   cannot close, without naming them. Closing all sessions is refused.
    ///   The sessions change stream carries no data and stays open to it.
    ///   Recordings are refused.
    /// - It can list SSH known host entries only for a host and port that
    ///   match an SSH target it created, and add and delete them only if no
    ///   target of somebody else and none with a stored credential connects
    ///   there or through a jump host there; the rest of the configuration
    ///   stays refused. A host key accepted while connecting to a target it
    ///   created is stored under the same rule. A target it created that has a
    ///   stored credential is connected to only if its host key is known.
    /// - On a target it can use a password, token or key it typed in, and the
    ///   default SSH keys while one is marked as default. A secret reference,
    ///   another stored credential, a stored SSH key, certificates from a
    ///   secret backend, the cloud identity and a Unix socket are refused,
    ///   unless the target already has them and its connection stays the same.
    /// - It finds only the users, access roles and stored SSH keys that have
    ///   to do with it: a user it created, or one who holds a role inside its
    ///   prefix or on a target it created, not revoked or expired. Any other
    ///   user is found by its whole name or its id,
    ///   and shown with these two only. It finds no admin roles, except those
    ///   a user holds. It reads the public keys of the users it finds, and
    ///   other credentials only of users whose credentials it may change.
    /// - It cannot read the log, the login protection reports, the sync
    ///   history, the parameters or the list of secret backends.
    /// - It can check the SSH host key of, and name as a jump host, only a
    ///   target it created, and issue a ticket only for a target it created.
    ///   The ticket's user can be anybody. The secret backends' resolve test
    ///   and usage list are refused.
    ///
    /// A start-up error is raised for an empty username or prefix, one with
    /// leading or trailing whitespace, two usernames equal ignoring case, and
    /// two prefixes where one starts with the other (including equal ones).
    /// A name that matches no user is logged as a warning at start-up, and so
    /// is each prefix that some existing access roles or target groups already
    /// start with (with the count and up to 20 names of each), so they can be
    /// checked before the account is listed.
    ///
    /// Whatever its admin roles grant, a listed user holds at most the target,
    /// user, access role and ticket permissions and the session view and
    /// terminate permissions. It never holds configuration (known hosts, LDAP,
    /// parameters, IP unblock), GitOps, SSH keys, admin roles, session
    /// approval, ticket requests, or the recording views.
    ///
    /// Do not list an account yet: the addresses of a listed account's targets
    /// are not limited, and an account that may create users lists every user
    /// of an LDAP server.
    ///
    /// The rules are checked on each request of a listed user. Credentials it
    /// set on a user it created stay with that user if an unlimited admin later
    /// grants the user other roles, and roles that single sign-on mappings grant
    /// follow the same rule, so the user can then sign in with them. A grant
    /// by any caller of a role outside the prefix to a user created by a
    /// listed account is not refused but is logged as a warning, naming the
    /// user, the role and the creating account.
    #[serde(default)]
    pub access_role_name_prefixes: BTreeMap<String, String>,

    /// One address, or a list of addresses (e.g. `127.0.0.1:8888` and
    /// `[::1]:8888`), all served by the same HTTP server. A list is never
    /// empty and has no repeated address. Without `external_port` they must
    /// share one port; with it, URLs are built from that port.
    #[serde(
        default = "_default_http_listen",
        deserialize_with = "ListenEndpoint::deserialize_one_or_many"
    )]
    #[schemars(with = "ListenEndpointOrList")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    /// Other cluster nodes connect directly and are exempt
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// The domain web apps get their hostnames under, one label each: with
    /// `apps.example.com`, `shop.apps.example.com` is an app's name. Empty by
    /// default. When set, a name under it that no target is bound to is
    /// answered exactly as a target the visitor may not use, before and after
    /// the sign-in, so nobody can find out which apps exist by trying names.
    /// Targets with `public: true` are not hidden: they open for everyone.
    /// Warpgate refuses to start when the value is not a domain name (a port, a
    /// scheme, a wildcard and an IP address are not part of one).
    #[serde(default)]
    pub app_domain: String,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// Read `X-Forwarded-Host` and `X-Forwarded-Proto` for the URLs Warpgate
    /// builds. The client address never comes from `X-Forwarded-For`: set
    /// `client_ip_header` to the header your proxy writes it into.
    #[serde(default)]
    pub trust_x_forwarded_headers: bool,

    /// Take the client address from this request header alone (e.g. `CF-Connecting-IP`
    /// behind Cloudflare). A missing or malformed value, or the header sent more than
    /// once, falls back to the socket peer,
    /// never to `X-Forwarded-For`. Independent of `trust_x_forwarded_headers`.
    #[serde(default)]
    pub client_ip_header: Option<String>,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,

    /// How long a browser keeps the session cookie after sign-in. Using the
    /// session does not renew the cookie, so in a browser the session ends
    /// after this time or `session_lifetime`, whichever is shorter. The server
    /// enforces `session_lifetime`, whatever a client does with its cookie: to
    /// shorten sessions, set both.
    #[serde(default = "_default_cookie_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub cookie_max_age: Duration,

    /// How long a browser session lasts after its sign-in, however it is used
    /// meanwhile. Using the session does not extend it; only a new sign-in
    /// starts the time again. Re-authenticating as the same user within the session (a
    /// step-up for a sensitive action) and a change of the session's id do
    /// not. Applies to the sessions on target hosts opened from it and to
    /// ticket sessions alike, from when the ticket was used.
    ///
    /// At the limit the session is signed out: the next page load goes to the
    /// sign-in page, and API calls get 401. Connections opened from the
    /// session end at the same time: a web terminal or remote desktop is
    /// ended, with its connection to the target (the terminal's last screen
    /// stays on the page, read-only, and the page shows it disconnected), and
    /// WebSockets and streamed responses proxied to HTTP targets, and the web
    /// UI's live views and notification streams, are closed.
    #[serde(default = "_default_session_lifetime", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_lifetime: Duration,

    #[serde(default)]
    pub sni_certificates: Vec<SniCertificateConfig>,

    /// Serve HTTP without TLS. Only allowed when `listen` is a loopback address
    /// (127.0.0.0/8 or `::1`), or a list of them that share one port: Warpgate
    /// refuses to start otherwise. The session
    /// cookie is then `warpgate-loopback-session`: host-only, `HttpOnly`,
    /// `SameSite=Strict`, not `Secure`, kept for `cookie_max_age` up to 12 hours.
    /// Cookies are not scoped by port, so other services on localhost share the
    /// browser's cookies with Warpgate. A local reverse proxy in front of
    /// Warpgate should terminate TLS itself rather than rely on this mode.
    /// Requests must name a loopback host or the configured `external_host`,
    /// with the listening port; only the raw `Host` header is read, never
    /// `X-Forwarded-Host`, so a local proxy in front must pass the original
    /// `Host` through.
    /// Supported on Linux and macOS only, and refused when Warpgate runs as
    /// root. Other OS accounts on the machine can reach loopback too: a
    /// connection is served only when the connecting socket belongs to the
    /// account Warpgate runs as, and is otherwise closed before any HTTP is
    /// read. TCP carries no peer credentials, so after each accept the owner
    /// is looked up by the connection's addresses and ports. On Linux the
    /// kernel is asked for that one socket (`sock_diag`, or `/proc/net/tcp`
    /// where that is unavailable), and a socket belongs to the account that
    /// created it, wherever its descriptor is passed. On macOS the open
    /// sockets of every process Warpgate may inspect (those of its own
    /// account) are walked, and a socket belongs to the account when one of
    /// its processes other than Warpgate itself holds it, including a
    /// descriptor another account passed into that process. So on macOS a
    /// socket held only by processes Warpgate cannot inspect (root's or
    /// another account's) is never found and its connection is refused; a
    /// descriptor the account hands to another account's process still counts
    /// as the account's while one of the account's processes holds it too;
    /// and a target pointing at Warpgate's own port is refused, where Linux
    /// serves it. Every process of the account is trusted, including relays
    /// it runs (an `ssh -R` forward, a proxy it started): whoever reaches such
    /// a relay is served as that account. A local reverse proxy in front of
    /// Warpgate must run as the same account; one running as another account
    /// is refused. Each accept costs a lookup (one request to the kernel on
    /// Linux, a walk of the process table on macOS), at most 16 at a time (4 on
    /// macOS) and each bounded at 2 seconds including its wait for a turn; a
    /// lookup that fails or runs over refuses the connection: another local
    /// account can slow the listener down but not get through. Only this HTTP
    /// listener is checked, on each of its addresses (`127.0.0.1` and `::1`
    /// alike): the SSH listener, even on a loopback address,
    /// accepts any local account and relies on SSH authentication alone.
    /// A state-changing request or websocket upgrade, to Warpgate or to a
    /// target, that carries Warpgate's session cookie must carry an `Origin`
    /// equal to Warpgate's own (scheme, host and port), or without one
    /// `Sec-Fetch-Site: same-origin` or `none`; anything else, including such
    /// a request with neither header, gets a 403. Requests without the
    /// session cookie (admin tokens, ticket links) are not affected.
    /// HTTP targets may be reached through a Unix socket (`unix_socket`) only
    /// in this mode.
    #[serde(default)]
    pub plain_http_on_loopback: bool,

    /// Serve HTTP targets that have no hostname of their own (no
    /// `external_host`), reached on Warpgate's own host by target name. Off
    /// by default: such a target is not served, and each web target needs a
    /// hostname of its own. Turning it on brings back the old behaviour and
    /// logs a warning at start-up, because those targets share Warpgate's own
    /// web origin. Set in the config file only.
    #[serde(default)]
    pub serve_unbound_http_targets: bool,

    /// Plain text shown to a browser that opens a target without a Warpgate
    /// session, on a page in place of the redirect to the login form, below
    /// the heading "You're not signed in". API and websocket requests still
    /// get a 401.
    #[serde(default)]
    pub unauthenticated_message: Option<String>,

    /// Where a browser goes that opens a page on a host under the global
    /// `external_host` that no target is bound to, in place of Warpgate's
    /// login page: an absolute `http` or `https` URL without a user name,
    /// password, query or fragment, else Warpgate refuses to start. The host
    /// asked for is added as the one query parameter `host`; the path and the
    /// query asked for are not passed on. Not set by default. Warpgate's own
    /// hosts, the host of this URL, a host bound to a target and a name under
    /// `app_domain` are never redirected, nor is anything but a page load
    /// (API calls, websockets, other methods). A target served through
    /// `serve_unbound_http_targets` can then be opened on Warpgate's own host
    /// only.
    #[serde(default)]
    pub unknown_host_url: Option<String>,

    /// API endpoints allowed when using token auth. Each item is a "<METHOD> <path>".
    /// `<METHOD>` may be `*`. In `<path>`, `*` matches one segment and `**` any number.
    #[serde(default)]
    pub user_api_token_allowed_endpoints: Option<Vec<String>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            api_token_service_users: vec![],
            access_role_name_prefixes: BTreeMap::new(),
            listen: _default_http_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            app_domain: String::new(),
            certificate: "".into(),
            key: "".into(),
            trust_x_forwarded_headers: false,
            client_ip_header: None,
            session_max_age: _default_session_max_age(),
            cookie_max_age: _default_cookie_max_age(),
            session_lifetime: _default_session_lifetime(),
            sni_certificates: vec![],
            plain_http_on_loopback: false,
            serve_unbound_http_targets: false,
            unauthenticated_message: None,
            unknown_host_url: None,
            user_api_token_allowed_endpoints: None,
        }
    }
}

impl HttpConfig {
    /// `external_port`, else the listen port. With several listen addresses
    /// that is the first one's port, which `check_listen_ports` makes the
    /// only one unless `external_port` is set.
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }

    /// Refuses several listen addresses on different ports while
    /// `external_port` is unset: the URLs Warpgate builds carry one port, and
    /// guessing which listener it is would send some browsers elsewhere.
    pub fn check_listen_ports(&self) -> anyhow::Result<()> {
        if self.external_port.is_none() && !self.listen.has_one_port() {
            anyhow::bail!(
                "`http.listen` ({:?}) has addresses on different ports; set `http.external_port` or use one port",
                self.listen
            );
        }
        Ok(())
    }

    /// Refuses an `app_domain` that is not a domain name. Taking it for
    /// "not set" would leave app names open to guessing without a word.
    pub fn check_app_domain(&self) -> anyhow::Result<()> {
        let domain = self.app_domain.as_str();
        let is_ip_address = domain
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
        if domain.is_empty()
            || (domain.len() <= 253 && domain.split('.').all(is_hostname_label) && !is_ip_address)
        {
            return Ok(());
        }
        anyhow::bail!(
            "`http.app_domain` is `{domain}`, which is not a domain name; use a bare one like `apps.example.com`, or leave it out"
        );
    }

    /// `unknown_host_url` as a URL, `None` when it is not set. Refuses
    /// anything but an absolute `http` or `https` URL with a host and without
    /// a user name, password, query or fragment. Stricter than the URL parser,
    /// which repairs what it can (`https:host`, a backslash, a line break).
    /// The error leaves the value out: it may hold a password.
    pub fn unknown_host_url(&self) -> anyhow::Result<Option<Url>> {
        let Some(value) = self.unknown_host_url.as_deref() else {
            return Ok(None);
        };
        let url = value.split_once("://").and_then(|(scheme, rest)| {
            let authority = rest.split('/').next().unwrap_or_default();
            let plain = (scheme.eq_ignore_ascii_case("http")
                || scheme.eq_ignore_ascii_case("https"))
                && !authority.is_empty()
                && !authority.contains('@')
                && !value.contains(|c: char| {
                    c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '\\')
                });
            plain.then(|| Url::parse(value).ok()).flatten()
        });
        url.map(Some).ok_or_else(|| {
            anyhow::anyhow!(
                "`http.unknown_host_url` must be an absolute http or https URL with a host and without a user name, password, query or fragment, like `https://www.example.com/unknown-address`; or leave it out"
            )
        })
    }

    /// The start-up warning for `serve_unbound_http_targets`, when it is on.
    pub fn serve_unbound_http_targets_warning(&self) -> Option<String> {
        self.serve_unbound_http_targets.then(|| {
            "`http.serve_unbound_http_targets` is on: HTTP targets with no `external_host` are served on Warpgate's own host and share its web origin. Give each web target a hostname of its own and turn this off.".to_owned()
        })
    }

    /// Refuses `plain_http_on_loopback` on a listen address that is not a
    /// loopback one, wildcards included: plain HTTP is never served off the
    /// loopback interface. Also refused on platforms where Warpgate cannot
    /// tell which OS account opened a loopback connection.
    ///
    /// With several addresses, every one must be loopback: one that is not
    /// refuses the whole config. They must also share one port, even with
    /// `external_port` set: the `Host` check of a plain-HTTP loopback
    /// listener compares against a single port, so a listener on another one
    /// would answer 421 to every valid request. `http.listen` is the only listener that
    /// serves the web session: the other protocols' listeners never read the
    /// session cookie, so there is no other listener to check here.
    pub fn check_plain_http_on_loopback(&self) -> anyhow::Result<()> {
        if !self.plain_http_on_loopback {
            return Ok(());
        }
        if !self.listen.is_loopback() {
            anyhow::bail!(
                "`http.plain_http_on_loopback` is set, but `http.listen` ({:?}) is not all loopback addresses (127.0.0.0/8 or ::1); refusing to serve plain HTTP",
                self.listen
            );
        }
        if !self.listen.has_one_port() {
            anyhow::bail!(
                "`http.plain_http_on_loopback` is set, but `http.listen` ({:?}) has addresses on different ports; every address must use the same port",
                self.listen
            );
        }
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            anyhow::bail!(
                "`http.plain_http_on_loopback` is only supported on Linux and macOS, where Warpgate can check which OS account opened each connection"
            );
        }
        Ok(())
    }

    /// Refuses an `access_role_name_prefixes` entry whose username or prefix
    /// is empty or has leading or trailing whitespace. An empty prefix would
    /// match every role name, and a padded username matches no user, so
    /// either one would silently fail to limit anything.
    pub fn check_access_role_name_prefixes(&self) -> anyhow::Result<()> {
        for (index, (name, prefix)) in self.access_role_name_prefixes.iter().enumerate() {
            for (other, other_prefix) in self.access_role_name_prefixes.iter().skip(index + 1) {
                if name.to_lowercase() == other.to_lowercase() {
                    anyhow::bail!(
                        "`http.access_role_name_prefixes` lists `{name}` and `{other}`, which are the same username ignoring case"
                    );
                }
                if prefix.starts_with(other_prefix.as_str())
                    || other_prefix.starts_with(prefix.as_str())
                {
                    anyhow::bail!(
                        "`http.access_role_name_prefixes` gives `{name}` the prefix `{prefix}` and `{other}` the prefix `{other_prefix}`; one starts with the other, so a role name could fall under both"
                    );
                }
            }
            if name.is_empty() || name.trim() != name {
                anyhow::bail!(
                    "`http.access_role_name_prefixes` has the username `{name}`, which is empty or has leading or trailing whitespace; names are matched exactly, so it would match no user"
                );
            }
            if prefix.is_empty() || prefix.trim() != prefix {
                anyhow::bail!(
                    "`http.access_role_name_prefixes` gives `{name}` the prefix `{prefix}`, which is empty or has leading or trailing whitespace; an empty prefix would match every role name"
                );
            }
        }
        Ok(())
    }
}

impl IntoTlsCertificateRelativePaths for HttpConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

impl IntoTlsCertificateRelativePaths for SniCertificateConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct MySqlConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_mysql_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// The server version advertised to clients during the handshake.
    /// We can't auto-match the target's version since the target is only known
    /// after the handshake, but clients use it to pick a protocol dialect.
    #[serde(default = "_default_mysql_advertised_version")]
    pub advertised_version: String,
}

impl Default for MySqlConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_mysql_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            advertised_version: _default_mysql_advertised_version(),
        }
    }
}

impl MySqlConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct KubernetesConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_kubernetes_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_kubernetes_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            session_max_age: _default_session_max_age(),
        }
    }
}

impl KubernetesConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct PostgresConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_postgres_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_postgres_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl PostgresConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct VncConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_vnc_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// Enable Apple-DH (ARD / type 30) auth. It does not support TLS unlike VeNCrypt
    #[serde(default = "_default_false")]
    pub enable_ard_auth: bool,
}

impl Default for VncConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_vnc_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            enable_ard_auth: false,
        }
    }
}

impl VncConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RdpConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_rdp_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for RdpConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_rdp_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl RdpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RecordingsConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_recordings_path")]
    pub path: String,
}

impl Default for RecordingsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: _default_recordings_path(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct LogConfig {
    #[serde(default = "_default_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub retention: Duration,

    #[serde(default = "_default_audit_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub audit_retention: Duration,

    #[serde(default)]
    pub send_to: Option<String>,

    #[serde(default)]
    pub format: LogFormat,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            retention: _default_retention(),
            audit_retention: _default_audit_retention(),
            send_to: None,
            format: LogFormat::default(),
        }
    }
}

/// Per-protocol step-up SSO re-auth intervals.
///
/// When set for a given protocol, the protocol handler consults a freshness
/// stamp (e.g. `credentials_public_key.last_sso_at` for SSH pubkey) and, if
/// the last step-up is older than the interval (or never happened), forces
/// a `WebUserApproval` / SSO handshake before granting the session.
///
/// Leaving a field as `None` disables the step-up gate for that protocol -
/// existing auth behaviour is unchanged. The Kubernetes, MySQL and Postgres
/// fields are accepted so an existing config keeps parsing, but they no-op
/// and warn at load time.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct StepUpIntervalConfig {
    /// Per-pubkey step-up interval for SSH (`credentials_public_key.last_sso_at`).
    ///
    /// Also bounds open connections: an SSH connection that logged in with a
    /// key closes when that key's `last_sso_at` plus this interval passes,
    /// and the reconnect asks for SSO. The interval is re-read from the live
    /// config, so a change applies to connections already open.
    ///
    /// Turning step-up on closes, within about 10 s, every open key connection
    /// whose key has no SSO stamp inside the interval. A zero interval makes key
    /// login unusable: the connection closes straight after its SSO. The deadline
    /// follows the wall clock, so a clock step moves it by the size of the step.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub ssh: Option<Duration>,

    /// Per-session step-up interval for HTTP (stored on the Poem session).
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub http: Option<Duration>,

    /// Accepted for compatibility; no-ops and logs a warning on config load.
    /// The Kubernetes certificate gate was never switched on (nothing stamped
    /// a certificate, so enabling it would have refused every certificate)
    /// and was dropped in the 0.29.1 upgrade.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub kubernetes: Option<Duration>,

    /// Accepted for forward-compat; MySQL is password-only upstream, so this
    /// currently no-ops and logs a warning on config load.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub mysql: Option<Duration>,

    /// Accepted for forward-compat; Postgres is password-only upstream, so this
    /// currently no-ops and logs a warning on config load.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub postgres: Option<Duration>,

    /// Service users whose SSH public-key sign-in skips the `ssh` step-up
    /// check. Empty by default.
    ///
    /// An entry applies only while the user has no SSO and no password
    /// credential, and only for a sign-in made with one of the entry's listed
    /// key fingerprints (and, when `targets` is given, for one of those
    /// targets). Anything else is checked as usual. Tickets, other protocols
    /// and users not listed here are not affected.
    ///
    /// A connection admitted this way ends within about 10 s when a key it
    /// signed in with is deleted or replaced, or when the user gains an SSO or
    /// password credential, as well as when the config stops covering it.
    #[serde(default, deserialize_with = "deserialize_exempt_users")]
    pub exempt_users: Vec<StepUpExemptUser>,

    /// Longest an SSH connection admitted through `exempt_users` stays open
    /// (default 4h). The connection is ended when this passes, and sooner if
    /// a config reload no longer lists its user, key or target. Must be
    /// greater than zero and at most 24h; any other value is refused when the
    /// config is loaded (a reload with such a value leaves the running config
    /// in place).
    #[serde(default = "default_exempt_max_session", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub exempt_max_session: Duration,
}

pub const DEFAULT_EXEMPT_MAX_SESSION: Duration = Duration::from_secs(4 * 60 * 60);
pub const MAX_EXEMPT_MAX_SESSION: Duration = Duration::from_secs(24 * 60 * 60);

const fn default_exempt_max_session() -> Duration {
    DEFAULT_EXEMPT_MAX_SESSION
}

impl Default for StepUpIntervalConfig {
    fn default() -> Self {
        Self {
            ssh: None,
            http: None,
            kubernetes: None,
            mysql: None,
            postgres: None,
            exempt_users: Vec::new(),
            exempt_max_session: DEFAULT_EXEMPT_MAX_SESSION,
        }
    }
}

/// One entry of `step_up_interval.exempt_users`.
///
/// All names are matched exactly (no wildcards, no patterns).
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StepUpExemptUser {
    /// Exact username of the service user.
    pub user: String,

    /// OpenSSH SHA256 fingerprints (`SHA256:...`, as printed by
    /// `ssh-keygen -lf`) of the keys the exemption covers. Required and
    /// non-empty. A key added to the user later is not covered.
    pub keys: Vec<String>,

    /// Exact target names the exemption is limited to. When omitted the
    /// exemption applies to every target. When given it must not be empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<String>>,
}

impl StepUpExemptUser {
    /// Reject an entry that could not be matched exactly, with a message that
    /// names the problem.
    pub fn check(&self) -> Result<(), String> {
        check_exact_name("user", &self.user)?;
        if self.keys.is_empty() {
            return Err(format!(
                "`keys` is required for user `{}` and must list at least one SHA256 key fingerprint",
                self.user
            ));
        }
        for key in &self.keys {
            check_sha256_fingerprint(key)?;
        }
        if let Some(targets) = &self.targets {
            if targets.is_empty() {
                return Err(format!(
                    "`targets` for user `{}` is empty: list the target names or leave `targets` out to cover every target",
                    self.user
                ));
            }
            for target in targets {
                check_exact_name("targets", target)?;
            }
        }
        Ok(())
    }
}

/// Names in `exempt_users` are compared as written, so a value that looks
/// like a pattern (or is blank) is refused instead of being quietly taken
/// literally.
fn check_exact_name(field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("`{field}` must not be empty"));
    }
    if value.contains(['*', '?']) {
        return Err(format!(
            "`{field}` value `{value}` contains a wildcard; names must be written out exactly"
        ));
    }
    Ok(())
}

/// Accepts exactly the form `ssh-keygen -lf` prints: `SHA256:` and 43
/// unpadded base64 characters.
fn check_sha256_fingerprint(value: &str) -> Result<(), String> {
    use russh::keys::HashAlg;
    use russh::keys::ssh_key::Fingerprint;

    match value.parse::<Fingerprint>() {
        Ok(fingerprint)
            if fingerprint.algorithm() == HashAlg::Sha256 && fingerprint.to_string() == value =>
        {
            Ok(())
        }
        _ => Err(format!(
            "`keys` value `{value}` is not an OpenSSH SHA256 fingerprint (expected `SHA256:` followed by 43 base64 characters, as printed by `ssh-keygen -lf`)"
        )),
    }
}

fn deserialize_exempt_users<'de, D>(deserializer: D) -> Result<Vec<StepUpExemptUser>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let entries = Vec::<StepUpExemptUser>::deserialize(deserializer)?;
    for (index, entry) in entries.iter().enumerate() {
        entry.check().map_err(|message| {
            serde::de::Error::custom(format!("step_up_interval.exempt_users[{index}]: {message}"))
        })?;
    }
    Ok(entries)
}

impl StepUpIntervalConfig {
    /// Refuse an `exempt_max_session` of zero or above 24h. An error here
    /// stops start-up, and a reload keeps the running config.
    pub fn check_exempt_max_session(&self) -> anyhow::Result<()> {
        if self.exempt_max_session.is_zero() {
            anyhow::bail!(
                "`step_up_interval.exempt_max_session` must be greater than zero (default 4h, at most 24h)"
            );
        }
        if self.exempt_max_session > MAX_EXEMPT_MAX_SESSION {
            anyhow::bail!(
                "`step_up_interval.exempt_max_session` ({:?}) is above the 24h maximum",
                self.exempt_max_session
            );
        }
        Ok(())
    }

    /// The `exempt_users` entries naming exactly this user.
    pub fn exempt_entries_for<'a>(
        &'a self,
        username: &'a str,
    ) -> impl Iterator<Item = &'a StepUpExemptUser> + 'a {
        self.exempt_users
            .iter()
            .filter(move |entry| entry.user == username)
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct WarpgateConfigStore {
    #[serde(default)]
    pub sso_providers: Vec<SsoProviderConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recordings: Option<RecordingsConfig>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// For SQLite, `sqlite:<directory>`: the database is
    /// `<directory>/db.sqlite3`, relative to the config file's directory.
    /// As in any URL, write `%`, `?` and `#` in the path as `%25`, `%3F` and
    /// `%23`.
    #[serde(default = "_default_database_url")]
    #[schemars(with = "String")]
    pub database_url: Secret<String>,

    #[serde(default)]
    pub ssh: SshConfig,

    #[serde(default)]
    pub http: HttpConfig,

    #[serde(default)]
    pub kubernetes: KubernetesConfig,

    #[serde(default)]
    pub mysql: MySqlConfig,

    #[serde(default)]
    pub postgres: PostgresConfig,

    #[serde(default)]
    pub vnc: VncConfig,

    #[serde(default)]
    pub rdp: RdpConfig,

    #[serde(default)]
    pub log: LogConfig,

    /// Per-protocol step-up SSO re-auth intervals. See
    /// [`StepUpIntervalConfig`]. `None` (the default) means no step-up on
    /// any surface - existing behaviour unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_interval: Option<StepUpIntervalConfig>,
}

impl Default for WarpgateConfigStore {
    fn default() -> Self {
        Self {
            sso_providers: vec![],
            recordings: <_>::default(),
            external_host: None,
            database_url: _default_database_url(),
            ssh: <_>::default(),
            http: <_>::default(),
            kubernetes: <_>::default(),
            mysql: <_>::default(),
            postgres: <_>::default(),
            vnc: <_>::default(),
            rdp: <_>::default(),
            log: <_>::default(),
            step_up_interval: None,
        }
    }
}

/// Ceiling for `ssh.web_auth_wait_timeout`.
///
/// `AuthStateStore`'s vacuum reclaims auth states 10 minutes after they are
/// created, so an SSH session waiting longer than that is waiting on a state
/// that no longer exists: the extra time can never produce an approval. A
/// larger configured value is not merely inadvisable, it is inert — so
/// [`WarpgateConfig::validate`] clamps it here rather than only warning.
pub const MAX_WEB_AUTH_WAIT_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct WarpgateConfig {
    pub store: WarpgateConfigStore,
}

/// Ignores anything that does not look like a bare hostname or at least a
/// legacy host:port.
fn bare_host_name(value: &str) -> Option<String> {
    Some(value.parse::<Authority>().ok()?.host().to_owned())
}

impl WarpgateConfig {
    pub fn external_host_name(&self) -> Option<String> {
        bare_host_name(self.store.external_host.as_deref()?)
    }

    /// The host where /@warpgate API access is allowed, here either the HTTP external host or the global external host
    pub fn control_plane_host(&self) -> Option<String> {
        let external_host = self.external_host_name()?;
        Some(
            self.store
                .http
                .external_host
                .as_deref()
                .and_then(bare_host_name)
                .unwrap_or(external_host),
        )
    }

    /// Warn about, and where a value would otherwise be silently inert,
    /// correct, config that parses but cannot do what it says.
    pub fn validate(&mut self) {
        for name in &self.store.http.api_token_service_users {
            if name.trim() != name || name.is_empty() {
                emit_config_warning(format!(
                    "`http.api_token_service_users` lists `{name}`, which is empty or has leading or trailing whitespace; names are matched exactly, so it matches no user."
                ));
            }
        }

        // Not an early return: the checks below must run whether or not
        // `external_host` is set.
        if let Some(ext) = self.store.external_host.as_deref() {
            let tip = "`external_host` takes a bare hostname - set the external port via the `http.external_port` instead.";
            match self.external_host_name() {
                None => emit_config_warning(format!(
                    "Your `external_host` config option is set to `{ext}`, which is not a hostname and will be ignored. {tip}"
                )),
                Some(host) if host != ext => emit_config_warning(format!(
                    "Your `external_host` config option is set to `{ext}` - only `{host}` will be used. {tip}"
                )),
                Some(_) => {}
            }
        }

        if let Some(ref step_up) = self.store.step_up_interval {
            if step_up.kubernetes.is_some() {
                emit_config_warning("`step_up_interval.kubernetes` is accepted but no-ops: the Kubernetes certificate step-up gate was removed.".to_owned());
            }
            if step_up.mysql.is_some() {
                emit_config_warning("`step_up_interval.mysql` is accepted but currently no-ops (MySQL is password-only upstream, no SSO path).".to_owned());
            }
            if step_up.postgres.is_some() {
                emit_config_warning("`step_up_interval.postgres` is accepted but currently no-ops (Postgres is password-only upstream, no SSO path).".to_owned());
            }
            let mut seen_users = std::collections::HashSet::new();
            for entry in &step_up.exempt_users {
                if !seen_users.insert(entry.user.as_str()) {
                    emit_config_warning(format!(
                        "`step_up_interval.exempt_users` lists `{}` more than once; each entry is applied on its own.",
                        entry.user
                    ));
                }
                let mut seen_keys = std::collections::HashSet::new();
                for key in &entry.keys {
                    if !seen_keys.insert(key.as_str()) {
                        emit_config_warning(format!(
                            "`step_up_interval.exempt_users` entry for `{}` lists the key `{key}` more than once.",
                            entry.user
                        ));
                    }
                }
            }
        }

        // The session cookie is `SameSite=Lax`, so a provider that posts its
        // response back from its own site arrives without the session the
        // handshake is bound to, and the sign-in cannot complete.
        for provider in &self.store.sso_providers {
            if provider
                .provider
                .extra_parameters()
                .get("response_mode")
                .is_some_and(|mode| mode == "form_post")
            {
                emit_config_warning(format!(
                    "SSO provider `{}` ({}) returns its response by a cross-site form POST (`response_mode=form_post`). The session cookie is `SameSite=Lax`, so the browser does not send it on that POST and sign-in with this provider fails; it needs the `query` response mode, which Warpgate does not use for this provider.",
                    provider.name,
                    provider.provider.label(),
                ));
            }
        }

        if self.store.ssh.web_auth_wait_timeout > MAX_WEB_AUTH_WAIT_TIMEOUT {
            let requested = self.store.ssh.web_auth_wait_timeout;
            self.store.ssh.web_auth_wait_timeout = MAX_WEB_AUTH_WAIT_TIMEOUT;
            emit_config_warning(format!(
                "`ssh.web_auth_wait_timeout` was set to {}s, which exceeds the `AuthStateStore` vacuum horizon of 10 minutes; it has been clamped to {}s. Waiting longer cannot help — the auth state is vacuumed at that horizon.",
                requested.as_secs(),
                MAX_WEB_AUTH_WAIT_TIMEOUT.as_secs(),
            ));
        }
        if self.store.ssh.web_auth_auto_continue
            && self.store.ssh.web_auth_wait_timeout < Duration::from_secs(20)
        {
            emit_config_warning("`ssh.web_auth_auto_continue` is enabled with `web_auth_wait_timeout` < 20s (less than twice the 10s poll cadence).".to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        CredentialKind, HttpConfig, MAX_WEB_AUTH_WAIT_TIMEOUT, Secret, SshConfig, StepUpExemptUser,
        StepUpIntervalConfig, UserAuthCredential, UserPasswordCredential, UserPublicKeyCredential,
        UserRequireCredentialsPolicy, WarpgateConfig, WarpgateConfigStore,
    };

    #[test]
    fn keepalive_interval_is_a_humantime_string() {
        let config = serde_json::from_str::<SshConfig>(r#"{"keepalive_interval": "1m"}"#).unwrap();
        assert_eq!(config.keepalive_interval, Some(Duration::from_secs(60)));
        assert!(
            serde_json::to_string(&config)
                .unwrap()
                .contains(r#""keepalive_interval":"1m""#)
        );
    }

    #[test]
    fn unit_api_token_service_users_default_is_empty_and_parses() {
        assert!(
            super::HttpConfig::default()
                .api_token_service_users
                .is_empty()
        );
        let empty: super::HttpConfig = serde_json::from_str("{}").unwrap();
        assert!(empty.api_token_service_users.is_empty());
        let parsed: super::HttpConfig =
            serde_json::from_str(r#"{"api_token_service_users": ["svc-a", "Svc-B"]}"#).unwrap();
        assert_eq!(parsed.api_token_service_users, vec!["svc-a", "Svc-B"]);
    }

    fn http_config(json: &str) -> super::HttpConfig {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn unit_access_role_name_prefixes_default_is_empty_and_parses() {
        assert!(
            super::HttpConfig::default()
                .access_role_name_prefixes
                .is_empty()
        );
        assert!(
            http_config("{\"listen\": \"0.0.0.0:8888\"}")
                .access_role_name_prefixes
                .is_empty()
        );
        let parsed =
            http_config(r#"{"access_role_name_prefixes": {"svc-a": "team-a/", "Svc-B": "b-"}}"#);
        assert_eq!(parsed.access_role_name_prefixes.len(), 2);
        assert_eq!(parsed.access_role_name_prefixes["svc-a"], "team-a/");
        assert_eq!(parsed.access_role_name_prefixes["Svc-B"], "b-");
        assert!(parsed.check_access_role_name_prefixes().is_ok());
        assert!(
            super::HttpConfig::default()
                .check_access_role_name_prefixes()
                .is_ok()
        );
    }

    #[test]
    fn unit_access_role_name_prefixes_refuse_empty_and_padded_entries() {
        for json in [
            r#"{"access_role_name_prefixes": {"": "a-"}}"#,
            r#"{"access_role_name_prefixes": {" svc": "a-"}}"#,
            r#"{"access_role_name_prefixes": {"svc ": "a-"}}"#,
            r#"{"access_role_name_prefixes": {"svc": ""}}"#,
            r#"{"access_role_name_prefixes": {"svc": " a-"}}"#,
            r#"{"access_role_name_prefixes": {"svc": "a- "}}"#,
        ] {
            assert!(
                http_config(json).check_access_role_name_prefixes().is_err(),
                "{json} must be refused"
            );
        }
    }

    #[test]
    fn unit_access_role_name_prefixes_refuse_case_twins_and_overlapping_prefixes() {
        for json in [
            r#"{"access_role_name_prefixes": {"svc": "a-", "SVC": "b-"}}"#,
            r#"{"access_role_name_prefixes": {"x": "cove", "y": "cove-staging"}}"#,
            r#"{"access_role_name_prefixes": {"x": "cove-staging", "y": "cove"}}"#,
            r#"{"access_role_name_prefixes": {"x": "same-", "y": "same-"}}"#,
        ] {
            assert!(
                http_config(json).check_access_role_name_prefixes().is_err(),
                "{json} must be refused"
            );
        }
        // Prefixes are case-sensitive, so these do not overlap.
        assert!(
            http_config(r#"{"access_role_name_prefixes": {"x": "Cove-", "y": "cove-"}}"#)
                .check_access_role_name_prefixes()
                .is_ok()
        );
        assert!(
            http_config(r#"{"access_role_name_prefixes": {"x": "a-", "y": "b-"}}"#)
                .check_access_role_name_prefixes()
                .is_ok()
        );
    }

    #[test]
    fn default_config_store_omits_recordings() {
        let config = serde_json::to_value(WarpgateConfigStore::default()).unwrap();
        let config = config.as_object().unwrap();

        assert!(!config.contains_key("recordings"));
    }

    #[test]
    fn external_host_name_keeps_only_a_hostname() {
        let name = |ext: &str| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: Some(ext.to_owned()),
                    ..Default::default()
                },
            }
            .external_host_name()
        };

        assert_eq!(
            name("warp.example.com").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(
            name("warp.example.com:8888").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(name("https://warp.example.com:8888"), None);
        assert_eq!(name("warp.example.com/gateway"), None);
    }

    #[test]
    fn control_plane_host_needs_external_host() {
        let host = |ext: Option<&str>, http_ext: Option<&str>| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: ext.map(ToOwned::to_owned),
                    http: super::HttpConfig {
                        external_host: http_ext.map(ToOwned::to_owned),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            }
            .control_plane_host()
        };

        assert_eq!(host(None, None), None);
        assert_eq!(host(None, Some("portal.example.com")), None);
        assert_eq!(
            host(Some("example.com"), None).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host(Some("example.com"), Some("portal.example.com:8443")).as_deref(),
            Some("portal.example.com")
        );
    }

    #[test]
    fn upgrade_to_otp_preserves_ssh_pubkey_and_avoids_duplicate_totp() {
        let pubkey_cred = UserAuthCredential::PublicKey(UserPublicKeyCredential {
            key: Secret::new("ssh-ed25519 AAAA".into()),
        });
        let pubkey_only = [pubkey_cred.clone()];
        let upgraded = UserRequireCredentialsPolicy::default().upgrade_to_otp(&pubkey_only);
        assert_eq!(upgraded.http, None);
        assert_eq!(
            upgraded.ssh,
            Some(vec![CredentialKind::PublicKey, CredentialKind::Totp])
        );

        let password_and_pubkey = [
            UserAuthCredential::Password(UserPasswordCredential {
                hash: Secret::new("hash".into()),
            }),
            pubkey_cred,
        ];
        let upgraded_both =
            UserRequireCredentialsPolicy::default().upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            upgraded_both.http,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );
        assert_eq!(
            upgraded_both.ssh,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );

        let already_upgraded = upgraded_both.upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            already_upgraded.http,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );
        assert_eq!(
            already_upgraded.ssh,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );

        let empty_vecs = UserRequireCredentialsPolicy {
            http: Some(vec![]),
            ssh: Some(vec![]),
            ..Default::default()
        }
        .upgrade_to_otp(&pubkey_only);
        assert_eq!(empty_vecs.http, Some(vec![]));
        assert_eq!(
            empty_vecs.ssh,
            Some(vec![CredentialKind::PublicKey, CredentialKind::Totp])
        );
    }

    #[test]
    fn unit_step_up_interval_default_is_none() {
        // Backwards compat: an unset top-level key means "no step-up anywhere".
        let store = WarpgateConfigStore::default();
        assert!(store.step_up_interval.is_none());
    }

    #[test]
    fn unit_step_up_interval_parses_humantime_per_protocol() {
        // Use a minimal store YAML to exercise humantime_serde on each field.
        let yaml = r#"
step_up_interval:
  ssh: 12h
  http: 30m
  kubernetes: 1d
"#;
        let parsed: WarpgateConfigStore = serde_yaml::from_str(yaml).unwrap();
        let s = parsed.step_up_interval.expect("step_up_interval parsed");
        assert_eq!(s.ssh, Some(Duration::from_secs(12 * 3600)));
        assert_eq!(s.http, Some(Duration::from_secs(30 * 60)));
        assert_eq!(s.kubernetes, Some(Duration::from_secs(24 * 3600)));
        // Unset -> None, not an error.
        assert_eq!(s.mysql, None);
        assert_eq!(s.postgres, None);
    }

    #[test]
    fn unit_step_up_interval_partial_populated_leaves_others_none() {
        // Operators should be free to enable step-up on SSH only without
        // having to declare every other protocol.
        let yaml = r#"
step_up_interval:
  ssh: 6h
"#;
        let parsed: WarpgateConfigStore = serde_yaml::from_str(yaml).unwrap();
        let s = parsed.step_up_interval.expect("step_up_interval parsed");
        assert_eq!(s.ssh, Some(Duration::from_secs(6 * 3600)));
        assert_eq!(s.http, None);
        assert_eq!(s.kubernetes, None);
    }

    #[test]
    fn unit_step_up_interval_empty_map_yields_all_none() {
        // An empty `step_up_interval:` block is legal but a no-op.
        let yaml = r#"
step_up_interval: {}
"#;
        let parsed: WarpgateConfigStore = serde_yaml::from_str(yaml).unwrap();
        let s = parsed.step_up_interval.expect("step_up_interval parsed");
        assert_eq!(s.ssh, None);
        assert_eq!(s.http, None);
    }

    #[test]
    fn unit_step_up_interval_config_default_is_all_none() {
        let s = StepUpIntervalConfig::default();
        assert!(s.ssh.is_none());
        assert!(s.http.is_none());
        assert!(s.kubernetes.is_none());
        assert!(s.mysql.is_none());
        assert!(s.postgres.is_none());
    }

    const KEY_A: &str = "SHA256:dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg";
    const KEY_B: &str = "SHA256:AhPclk0CCWxTYKmTC3eRTLDlONSTMyVg6sOgAoV+Kwc";

    fn step_up_yaml(exempt_users: &str) -> String {
        format!("step_up_interval:\n  ssh: 12h\n  exempt_users:\n{exempt_users}")
    }

    fn parse_exempt(exempt_users: &str) -> Result<Vec<StepUpExemptUser>, String> {
        serde_yaml::from_str::<WarpgateConfigStore>(&step_up_yaml(exempt_users))
            .map(|store| store.step_up_interval.unwrap().exempt_users)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn unit_step_up_exempt_users_default_is_empty() {
        assert!(StepUpIntervalConfig::default().exempt_users.is_empty());
        let parsed: WarpgateConfigStore =
            serde_yaml::from_str("step_up_interval:\n  ssh: 12h\n").unwrap();
        assert!(parsed.step_up_interval.unwrap().exempt_users.is_empty());
        let explicit: WarpgateConfigStore =
            serde_yaml::from_str("step_up_interval:\n  exempt_users: []\n").unwrap();
        assert!(explicit.step_up_interval.unwrap().exempt_users.is_empty());
    }

    #[test]
    fn unit_step_up_exempt_max_session_defaults_to_four_hours_and_parses() {
        assert_eq!(
            StepUpIntervalConfig::default().exempt_max_session,
            Duration::from_secs(4 * 3600)
        );
        let parsed: WarpgateConfigStore =
            serde_yaml::from_str("step_up_interval:\n  ssh: 12h\n").unwrap();
        assert_eq!(
            parsed.step_up_interval.unwrap().exempt_max_session,
            Duration::from_secs(4 * 3600)
        );
        let parsed: WarpgateConfigStore =
            serde_yaml::from_str("step_up_interval:\n  exempt_max_session: 30m\n").unwrap();
        assert_eq!(
            parsed.step_up_interval.unwrap().exempt_max_session,
            Duration::from_secs(1800)
        );
    }

    #[test]
    fn unit_step_up_exempt_max_session_bounds() {
        let with = |max: Duration| StepUpIntervalConfig {
            exempt_max_session: max,
            ..Default::default()
        };
        assert!(with(Duration::ZERO).check_exempt_max_session().is_err());
        assert!(
            with(Duration::from_secs(1))
                .check_exempt_max_session()
                .is_ok()
        );
        assert!(
            with(Duration::from_secs(86_400))
                .check_exempt_max_session()
                .is_ok()
        );
        assert!(
            with(Duration::from_secs(86_401))
                .check_exempt_max_session()
                .is_err()
        );
        assert!(
            StepUpIntervalConfig::default()
                .check_exempt_max_session()
                .is_ok()
        );
    }

    #[test]
    fn unit_step_up_exempt_users_parses_a_valid_list() {
        let users = parse_exempt(&format!(
            "    - user: qa\n      keys: [\"{KEY_A}\"]\n    - user: ci\n      keys: [\"{KEY_A}\", \"{KEY_B}\"]\n      targets: [staging, build-1]\n"
        ))
        .unwrap();
        assert_eq!(
            users,
            vec![
                StepUpExemptUser {
                    user: "qa".into(),
                    keys: vec![KEY_A.into()],
                    targets: None,
                },
                StepUpExemptUser {
                    user: "ci".into(),
                    keys: vec![KEY_A.into(), KEY_B.into()],
                    targets: Some(vec!["staging".into(), "build-1".into()]),
                },
            ]
        );
    }

    #[test]
    fn unit_step_up_exempt_users_refuses_a_wildcard_user() {
        for user in ["*", "qa*", "q?", "?"] {
            let error = parse_exempt(&format!("    - user: \"{user}\"\n      keys: [{KEY_A}]\n"))
                .unwrap_err();
            assert!(error.contains("wildcard"), "{user}: {error}");
            assert!(error.contains("exempt_users[0]"), "{user}: {error}");
        }
    }

    #[test]
    fn unit_step_up_exempt_users_refuses_an_empty_user() {
        for user in ["", "   "] {
            let error = parse_exempt(&format!("    - user: \"{user}\"\n      keys: [{KEY_A}]\n"))
                .unwrap_err();
            assert!(error.contains("must not be empty"), "{user:?}: {error}");
        }
    }

    #[test]
    fn unit_step_up_exempt_users_refuses_missing_or_empty_keys() {
        let missing = parse_exempt("    - user: qa\n").unwrap_err();
        assert!(missing.contains("keys"), "{missing}");

        let empty = parse_exempt("    - user: qa\n      keys: []\n").unwrap_err();
        assert!(empty.contains("`keys` is required"), "{empty}");
    }

    #[test]
    fn unit_step_up_exempt_users_refuses_a_malformed_fingerprint() {
        for key in [
            "",
            "dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg",
            "SHA256:",
            "SHA256:dCsd+OZuerp",
            "sha256:dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg",
            "SHA256:dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg=",
            "MD5:dCsd+OZuerpGdJl7d6JN1z8Qe4jKnWrhUHtPhQ2Ghtg",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPu/YbG0OTn/9QBTFDjJBQQhHk5XIRPXKYWNHm21np1q",
        ] {
            let error =
                parse_exempt(&format!("    - user: qa\n      keys: [\"{key}\"]\n")).unwrap_err();
            assert!(
                error.contains("not an OpenSSH SHA256 fingerprint"),
                "{key}: {error}"
            );
        }

        // One bad entry among good ones still refuses the whole list.
        let error = parse_exempt(&format!(
            "    - user: qa\n      keys: [\"{KEY_A}\", \"SHA256:nope\"]\n"
        ))
        .unwrap_err();
        assert!(error.contains("SHA256:nope"), "{error}");
    }

    #[test]
    fn unit_step_up_exempt_users_refuses_bad_targets_and_unknown_keys() {
        let empty = parse_exempt(&format!(
            "    - user: qa\n      keys: [{KEY_A}]\n      targets: []\n"
        ))
        .unwrap_err();
        assert!(empty.contains("`targets`"), "{empty}");

        let wildcard = parse_exempt(&format!(
            "    - user: qa\n      keys: [{KEY_A}]\n      targets: [\"stag*\"]\n"
        ))
        .unwrap_err();
        assert!(wildcard.contains("wildcard"), "{wildcard}");

        // A misspelt `targets` must not silently widen the exemption.
        let typo = parse_exempt(&format!(
            "    - user: qa\n      keys: [{KEY_A}]\n      target: [staging]\n"
        ))
        .unwrap_err();
        assert!(typo.contains("unknown field `target`"), "{typo}");
    }

    fn sso_provider(name: &str, provider: &str) -> warpgate_sso::SsoProviderConfig {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "provider": serde_json::from_str::<serde_json::Value>(provider).unwrap(),
        }))
        .unwrap()
    }

    #[test]
    fn unit_form_post_sso_provider_warns_that_sign_in_fails() {
        let apple = format!("apple-{}", uuid::Uuid::new_v4());
        let google = format!("google-{}", uuid::Uuid::new_v4());
        let mut config = WarpgateConfig {
            store: WarpgateConfigStore {
                sso_providers: vec![
                    sso_provider(
                        &apple,
                        r#"{"type":"apple","client_id":"c","client_secret":"s","key_id":"k","team_id":"t"}"#,
                    ),
                    sso_provider(
                        &google,
                        r#"{"type":"google","client_id":"c","client_secret":"s"}"#,
                    ),
                ],
                ..Default::default()
            },
        };
        config.validate();

        let warnings = super::warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains(&format!("`{apple}` (Apple)"))
                    && w.contains("response_mode=form_post")
                    && w.contains("`query` response mode")),
            "{warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains(&format!("`{google}`"))),
            "{warnings:?}"
        );
    }

    #[test]
    fn unit_step_up_exempt_users_warns_on_a_duplicate() {
        let user = format!("dup-{}", uuid::Uuid::new_v4());
        let entry = StepUpExemptUser {
            user: user.clone(),
            keys: vec![KEY_A.into(), KEY_A.into()],
            targets: None,
        };
        let mut config = WarpgateConfig {
            store: WarpgateConfigStore {
                step_up_interval: Some(StepUpIntervalConfig {
                    exempt_users: vec![entry.clone(), entry],
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        config.validate();

        let warnings = super::warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains(&format!("lists `{user}` more than once"))),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains(&format!("entry for `{user}` lists the key"))),
            "{warnings:?}"
        );
    }

    #[test]
    fn unit_step_up_exempt_entries_match_the_exact_username_only() {
        let config = StepUpIntervalConfig {
            exempt_users: vec![StepUpExemptUser {
                user: "qa".into(),
                keys: vec![KEY_A.into()],
                targets: None,
            }],
            ..Default::default()
        };
        assert_eq!(config.exempt_entries_for("qa").count(), 1);
        assert_eq!(config.exempt_entries_for("QA").count(), 0);
        assert_eq!(config.exempt_entries_for("qa2").count(), 0);
        assert_eq!(config.exempt_entries_for("").count(), 0);
    }

    #[test]
    fn unit_web_auth_auto_continue_config_defaults() {
        let config = SshConfig::default();
        assert!(!config.web_auth_auto_continue);
        assert_eq!(config.web_auth_wait_timeout, Duration::from_secs(120));
    }

    #[test]
    fn unit_web_auth_wait_timeout_above_the_vacuum_horizon_is_clamped() {
        // 700s parses fine, but the AuthStateStore vacuum reclaims the state at
        // 600s, so the extra 100s can never yield an approval. validate() must
        // correct it rather than leave a silently-inert value in place.
        let yaml = r#"
ssh:
  enable: true
  web_auth_wait_timeout: 700s
"#;
        let parsed: WarpgateConfigStore = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(parsed.ssh.web_auth_wait_timeout, Duration::from_secs(700));
        let mut config = WarpgateConfig { store: parsed };
        config.validate();
        assert_eq!(
            config.store.ssh.web_auth_wait_timeout,
            MAX_WEB_AUTH_WAIT_TIMEOUT
        );
    }

    /// The clamp must not depend on `external_host`: 0.29.1's `validate`
    /// returned early when it was unset, which would have skipped this check.
    #[test]
    fn unit_web_auth_wait_timeout_is_clamped_with_or_without_external_host() {
        for external_host in [None, Some("warpgate.example.com")] {
            let mut config = WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: external_host.map(str::to_owned),
                    ..Default::default()
                },
            };
            config.store.ssh.web_auth_wait_timeout = Duration::from_secs(700);
            config.validate();
            assert_eq!(
                config.store.ssh.web_auth_wait_timeout, MAX_WEB_AUTH_WAIT_TIMEOUT,
                "external_host = {external_host:?}"
            );
        }
    }

    #[test]
    fn unit_web_auth_wait_timeout_at_or_below_the_horizon_is_left_alone() {
        for secs in [30u64, 599, 600] {
            let yaml = format!(
                r#"
ssh:
  enable: true
  web_auth_wait_timeout: {secs}s
"#
            );
            let parsed: WarpgateConfigStore = serde_yaml::from_str(&yaml).unwrap();
            let mut config = WarpgateConfig { store: parsed };
            config.validate();
            assert_eq!(
                config.store.ssh.web_auth_wait_timeout,
                Duration::from_secs(secs),
                "{secs}s must not be clamped"
            );
        }
    }

    fn http_config_yaml(yaml: &str) -> super::HttpConfig {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn unit_http_listen_accepts_one_address_or_a_list() {
        let one = http_config_yaml("listen: \"127.0.0.1:8888\"");
        assert_eq!(one.listen.addresses().count(), 1);
        assert_eq!(one.listen.address(), "127.0.0.1:8888".parse().unwrap());
        // The default is unchanged.
        assert_eq!(
            super::HttpConfig::default().listen.address(),
            "[::]:8888".parse().unwrap()
        );
        assert_eq!(
            http_config_yaml("{}").listen,
            super::HttpConfig::default().listen
        );

        let many = http_config_yaml("listen: [\"127.0.0.1:8888\", \"[::1]:8888\"]");
        assert_eq!(
            many.listen.addresses().collect::<Vec<_>>(),
            [
                "127.0.0.1:8888".parse().unwrap(),
                "[::1]:8888".parse().unwrap()
            ]
        );
        // A list round-trips as a list, one address as a string.
        let again: super::HttpConfig =
            serde_yaml::from_str(&serde_yaml::to_string(&many).unwrap()).unwrap();
        assert_eq!(again.listen, many.listen);
        assert!(
            serde_yaml::to_string(&one)
                .unwrap()
                .contains("listen: 127.0.0.1:8888")
        );
    }

    #[test]
    fn unit_http_listen_refuses_an_empty_or_repeating_list() {
        for listen in ["[]", "[\"127.0.0.1:8888\", \"127.0.0.1:8888\"]"] {
            assert!(
                serde_yaml::from_str::<super::HttpConfig>(&format!("listen: {listen}")).is_err(),
                "{listen}"
            );
        }
    }

    /// With several listen addresses the external port is the shared listen
    /// port, or `external_port` when the ports differ.
    #[test]
    fn unit_http_external_port_with_several_listen_addresses() {
        let same = http_config_yaml("listen: [\"127.0.0.1:9000\", \"[::1]:9000\"]");
        assert!(same.check_listen_ports().is_ok());
        assert_eq!(same.external_port(), 9000);

        let differ = http_config_yaml("listen: [\"127.0.0.1:9000\", \"[::1]:9001\"]");
        assert!(differ.check_listen_ports().is_err());

        let set =
            http_config_yaml("listen: [\"127.0.0.1:9000\", \"[::1]:9001\"]\nexternal_port: 9443");
        assert!(set.check_listen_ports().is_ok());
        assert_eq!(set.external_port(), 9443);
    }

    #[test]
    fn unit_app_domain_is_empty_or_a_domain_name() {
        let check = |value: &str| {
            HttpConfig {
                app_domain: value.to_owned(),
                ..Default::default()
            }
            .check_app_domain()
        };
        assert!(
            http_config(r#"{"proxy_protocol": false}"#)
                .app_domain
                .is_empty()
        );
        assert_eq!(
            http_config(r#"{"app_domain": "apps.example.com"}"#).app_domain,
            "apps.example.com"
        );
        for good in [
            "",
            "apps.example.com",
            "Apps.Example.com",
            "a-1.test",
            "test",
        ] {
            assert!(check(good).is_ok(), "{good:?}");
        }
        let long = format!("{}.test", "a".repeat(64));
        for bad in [
            " ",
            " apps.example.com",
            ".apps.example.com",
            "apps.example.com.",
            "*.apps.example.com",
            "apps..example.com",
            "-apps.example.com",
            "apps_1.example.com",
            "apps.example.com:8443",
            "https://apps.example.com",
            "apps.example.com/",
            "192.0.2.1",
            "[::1]",
            "b\u{fc}cher.example.com",
            long.as_str(),
        ] {
            let error = check(bad).expect_err(bad).to_string();
            assert!(error.contains("http.app_domain"), "{error}");
        }
    }

    #[test]
    fn unit_unknown_host_url_is_unset_or_a_plain_web_address() {
        assert!(
            http_config(r#"{"proxy_protocol": false}"#)
                .unknown_host_url()
                .unwrap()
                .is_none()
        );
        let check = |value: &str| {
            HttpConfig {
                unknown_host_url: Some(value.to_owned()),
                ..Default::default()
            }
            .unknown_host_url()
        };
        for (good, url) in [
            ("https://www.example.com", "https://www.example.com/"),
            (
                "http://www.example.com:8080/a/b",
                "http://www.example.com:8080/a/b",
            ),
            ("HTTPS://WWW.example.com:443/A", "https://www.example.com/A"),
            ("https://192.0.2.1/a@b", "https://192.0.2.1/a@b"),
        ] {
            assert_eq!(check(good).unwrap().unwrap().as_str(), url, "{good:?}");
        }
        for bad in [
            "",
            " ",
            "www.example.com",
            "/unknown",
            "//www.example.com/unknown",
            "https:www.example.com",
            "https:/www.example.com",
            "https://",
            "https:///unknown",
            "https://:443/",
            "ftp://www.example.com/",
            "javascript://www.example.com/",
            "https://user@www.example.com/",
            "https://:hunter2@www.example.com/",
            "https://user:hunter2@www.example.com/",
            "https://@www.example.com/",
            "https://www.example.com/?",
            "https://www.example.com/?a=1",
            "https://www.example.com/#",
            "https://www.example.com/#a",
            "https://www.example.com\\a",
            " https://www.example.com/",
            "https://www.example.com/\n",
            "https://www.example.com:99999/",
            "https://www exa mple.com/",
        ] {
            let error = check(bad).expect_err(bad).to_string();
            assert!(error.contains("http.unknown_host_url"), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn unit_serve_unbound_http_targets_defaults_off() {
        let config = super::HttpConfig::default();
        assert!(!config.serve_unbound_http_targets);
        assert!(config.serve_unbound_http_targets_warning().is_none());
        let parsed = http_config_yaml("listen: \"0.0.0.0:8888\"");
        assert!(!parsed.serve_unbound_http_targets);
        assert!(parsed.serve_unbound_http_targets_warning().is_none());
    }

    #[test]
    fn unit_serve_unbound_http_targets_on_warns() {
        let parsed = http_config_yaml("serve_unbound_http_targets: true");
        assert!(parsed.serve_unbound_http_targets);
        let warning = parsed
            .serve_unbound_http_targets_warning()
            .expect("a warning when it is on");
        assert!(warning.contains("serve_unbound_http_targets"), "{warning}");
    }

    #[test]
    fn unit_plain_http_on_loopback_defaults_off() {
        let config = super::HttpConfig::default();
        assert!(!config.plain_http_on_loopback);
        let parsed = http_config_yaml("listen: \"127.0.0.1:8888\"");
        assert!(!parsed.plain_http_on_loopback);
    }

    #[test]
    fn unit_plain_http_on_loopback_accepts_loopback_listeners() {
        for listen in ["127.0.0.1:8888", "127.0.0.2:8888", "[::1]:8888"] {
            let config = http_config_yaml(&format!(
                "listen: \"{listen}\"\nplain_http_on_loopback: true"
            ));
            assert!(config.plain_http_on_loopback);
            assert!(
                config.check_plain_http_on_loopback().is_ok(),
                "{listen} must be accepted"
            );
        }
    }

    #[test]
    fn unit_plain_http_on_loopback_refuses_non_loopback_listeners() {
        for listen in [
            "203.0.113.10:8888",
            "198.51.100.7:8888",
            "[2001:db8::1]:8888",
        ] {
            let config = http_config_yaml(&format!(
                "listen: \"{listen}\"\nplain_http_on_loopback: true"
            ));
            let error = config
                .check_plain_http_on_loopback()
                .expect_err("a non-loopback listener must be refused");
            assert!(
                error.to_string().contains("plain_http_on_loopback"),
                "{error}"
            );
        }
    }

    /// A wildcard listens on loopback and on every other interface at once:
    /// a mixed listener, refused like any non-loopback one.
    #[test]
    fn unit_plain_http_on_loopback_refuses_mixed_listeners() {
        for listen in ["0.0.0.0:8888", "[::]:8888"] {
            let config = http_config_yaml(&format!(
                "listen: \"{listen}\"\nplain_http_on_loopback: true"
            ));
            assert!(
                config.check_plain_http_on_loopback().is_err(),
                "{listen} must be refused"
            );
        }
    }

    #[test]
    fn unit_plain_http_on_loopback_off_accepts_any_listener() {
        for listen in [
            "127.0.0.1:8888",
            "0.0.0.0:8888",
            "[::]:8888",
            "203.0.113.10:8888",
        ] {
            let config = http_config_yaml(&format!("listen: \"{listen}\""));
            assert!(config.check_plain_http_on_loopback().is_ok(), "{listen}");
        }
    }

    /// Loopback mode checks each connection on `http.listen`, on every
    /// address in it (`loopback_listener_checks_every_address`); that holds
    /// only while it is the one HTTP listener. A second listen field added to
    /// `HttpConfig` must get the same check before this test is updated.
    #[test]
    fn unit_http_config_has_a_single_listener() {
        let value = serde_json::to_value(super::HttpConfig::default()).unwrap();
        let mut listeners: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|key| key.contains("listen") || key.contains("port"))
            .collect();
        listeners.sort_unstable();
        assert_eq!(listeners, ["external_port", "listen"]);
    }

    #[test]
    fn unit_plain_http_on_loopback_needs_every_listen_address_loopback() {
        for (listen, ok) in [
            ("[\"127.0.0.1:8888\", \"[::1]:8888\"]", true),
            ("[\"127.0.0.1:8888\", \"203.0.113.10:8888\"]", false),
            ("[\"[::1]:8888\", \"203.0.113.10:8888\"]", false),
            ("[\"127.0.0.1:8888\", \"0.0.0.0:8888\"]", false),
            ("[\"127.0.0.1:8888\", \"[::]:8888\"]", false),
        ] {
            let config =
                http_config_yaml(&format!("listen: {listen}\nplain_http_on_loopback: true"));
            assert_eq!(
                config.check_plain_http_on_loopback().is_ok(),
                ok,
                "{listen}"
            );
        }
    }

    #[test]
    fn unit_plain_http_on_loopback_needs_one_listen_port() {
        for (listen, extra, ok) in [
            ("[\"127.0.0.1:8888\", \"[::1]:8889\"]", "", false),
            (
                "[\"127.0.0.1:8888\", \"[::1]:8889\"]",
                "\nexternal_port: 9443",
                false,
            ),
            ("[\"127.0.0.1:8888\", \"[::1]:8888\"]", "", true),
            ("\"127.0.0.1:8888\"", "", true),
        ] {
            let config = http_config_yaml(&format!(
                "listen: {listen}\nplain_http_on_loopback: true{extra}"
            ));
            assert_eq!(
                config.check_plain_http_on_loopback().is_ok(),
                ok,
                "{listen}{extra}"
            );
        }
        // Without loopback mode, several ports are the business of
        // `check_listen_ports` alone.
        let config = http_config_yaml("listen: [\"127.0.0.1:8888\", \"[::1]:8889\"]");
        assert!(config.check_plain_http_on_loopback().is_ok());
    }

    #[test]
    fn unit_unauthenticated_message_parses() {
        assert!(
            super::HttpConfig::default()
                .unauthenticated_message
                .is_none()
        );
        let config = http_config_yaml("unauthenticated_message: Open the Mac app to sign in.");
        assert_eq!(
            config.unauthenticated_message.as_deref(),
            Some("Open the Mac app to sign in.")
        );
    }
}
