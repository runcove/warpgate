use std::borrow::Cow;
use std::collections::HashMap;

use poem_openapi::registry::{MetaSchemaRef, Registry};
use poem_openapi::types::{IsObjectType, ParseError, ParseFromJSON, ParseResult, ToJSON, Type};
use poem_openapi::{Enum, Object, Union};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use warpgate_tls::{TlsCryptoLevel, TlsMode};

use super::defaults::{
    _default_empty_string, _default_empty_vec, _default_mysql_port,
    _default_postgres_idle_timeout_str, _default_postgres_port, _default_rdp_port,
    _default_ssh_ca_mount, _default_ssh_port, _default_username, _default_vnc_port,
};
use crate::secrets::{MaybeSecretRef, SecretRef, StoredSecrets};
use crate::{
    PostQuantumPolicy, Protocol, ProviderId, Secret, SshClientKeyId, StoredSecret, TargetGroupId,
    TargetId,
};

macro_rules! openapi_object_via {
    ($domain:ty, $api:ty) => {
        impl Type for $domain {
            const IS_REQUIRED: bool = true;
            type RawValueType = Self;
            type RawElementValueType = Self;

            fn name() -> Cow<'static, str> {
                <$api>::name()
            }

            fn schema_ref() -> MetaSchemaRef {
                <$api>::schema_ref()
            }

            fn register(registry: &mut Registry) {
                <$api>::register(registry);
            }

            fn as_raw_value(&self) -> Option<&Self::RawValueType> {
                Some(self)
            }

            fn raw_element_iter<'a>(
                &'a self,
            ) -> Box<dyn Iterator<Item = &'a Self::RawElementValueType> + 'a> {
                Box::new(std::iter::once(self))
            }
        }

        impl IsObjectType for $domain {}

        impl ParseFromJSON for $domain {
            fn parse_from_json(value: Option<serde_json::Value>) -> ParseResult<Self> {
                <$api>::parse_from_json(value)
                    .map(Into::into)
                    .map_err(ParseError::propagate)
            }
        }

        impl ToJSON for $domain {
            fn to_json(&self) -> Option<serde_json::Value> {
                <$api>::from(self.clone()).to_json()
            }
        }
    };
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct KubernetesTargetCertificateAuth {
    #[schemars(with = "String")]
    pub certificate: Secret<String>,
    pub private_key: MaybeSecretRef,
}

impl Default for KubernetesTargetCertificateAuth {
    fn default() -> Self {
        Self {
            certificate: Secret::new(String::new()),
            private_key: MaybeSecretRef::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(
    from = "SerializedTargetSSHOptions",
    into = "SerializedTargetSSHOptions"
)]
pub struct TargetSSHOptions {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub crypto_level: SshCryptoLevel,
    pub auth: SSHTargetAuth,
    pub jump_host: Option<TargetId>,
    pub env: Option<HashMap<String, String>>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum SshCryptoLevel {
    /// Adds SHA-1 key exchanges and MACs, CBC ciphers, 3DES, DSA and RSA-SHA1
    #[serde(rename = "allow_legacy")]
    AllowLegacy,
    /// Current secure algorithms
    #[serde(rename = "modern")]
    #[default]
    Modern,
    /// Only post-quantum hybrid key exchanges
    #[serde(rename = "post_quantum_only")]
    PostQuantumOnly,
}

// How `TargetSSHOptions` is read and written everywhere: the admin API, stored
// rows and GitOps resource files. It carries the boolean that `crypto_level`
// superseded, so that all three keep accepting it under one rule. The boolean
// and this struct go away in v0.32.
// Not a doc comment: poem and schemars would copy one into the schemas.
#[derive(Deserialize, Serialize, Object, JsonSchema)]
#[oai(rename = "TargetSSHOptions")]
#[schemars(rename = "TargetSSHOptions")]
struct SerializedTargetSSHOptions {
    host: String,
    #[serde(default = "_default_ssh_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    port: u16,
    #[serde(default = "_default_username")]
    username: String,
    /// Deprecated, to be removed in v0.32: use `crypto_level`. Ignored when
    /// `crypto_level` is set.
    //
    // Clients built before it became a plain boolean send it as null or leave
    // it out, and rows written then may hold a null: both mean false. The admin
    // API parses with poem-openapi and everything else with serde, so each gets
    // the rule. Parsing only: the schema still lists the field as required, as
    // every response carries it (`#[oai(default)]` would make it optional there).
    #[serde(default, deserialize_with = "deserialize_absent_or_null_as_false")]
    #[oai(deprecated, deserialize_with = "parse_absent_or_null_as_false")]
    #[schemars(extend("deprecated" = true))]
    allow_insecure_algos: bool,
    // No doc comment: a description wraps the enum reference in allOf, which
    // typescript-fetch misgenerates.
    #[serde(default)]
    crypto_level: Option<SshCryptoLevel>,
    #[serde(default)]
    auth: SSHTargetAuth,
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    jump_host: Option<TargetId>,
    /// Custom environment variables to inject into downstream SSH sessions
    #[serde(default)]
    env: Option<HashMap<String, String>>,
}

/// An absent or null boolean parses as false (poem-openapi).
fn parse_absent_or_null_as_false(value: Option<serde_json::Value>) -> ParseResult<bool> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(false),
        value => bool::parse_from_json(value),
    }
}

/// A null boolean deserializes as false (serde; an absent one takes the field's
/// `#[serde(default)]`).
fn deserialize_absent_or_null_as_false<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(false))
}

impl From<SerializedTargetSSHOptions> for TargetSSHOptions {
    fn from(serialized: SerializedTargetSSHOptions) -> Self {
        let from_boolean = if serialized.allow_insecure_algos {
            SshCryptoLevel::AllowLegacy
        } else {
            SshCryptoLevel::Modern
        };
        Self {
            host: serialized.host,
            port: serialized.port,
            username: serialized.username,
            crypto_level: serialized.crypto_level.unwrap_or(from_boolean),
            auth: serialized.auth,
            jump_host: serialized.jump_host,
            env: serialized.env,
        }
    }
}

impl From<TargetSSHOptions> for SerializedTargetSSHOptions {
    fn from(options: TargetSSHOptions) -> Self {
        Self {
            host: options.host,
            port: options.port,
            username: options.username,
            allow_insecure_algos: options.crypto_level == SshCryptoLevel::AllowLegacy,
            crypto_level: Some(options.crypto_level),
            auth: options.auth,
            jump_host: options.jump_host,
            env: options.env,
        }
    }
}

openapi_object_via!(TargetSSHOptions, SerializedTargetSSHOptions);

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum SSHTargetAuth {
    #[serde(rename = "password")]
    Password(SshTargetPasswordAuth),
    #[serde(rename = "publickey")]
    PublicKey(SshTargetPublicKeyAuth),
    #[serde(rename = "certificate")]
    Certificate(SshTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(SshTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct SshTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct SshTargetPublicKeyAuth {
    /// Specific stored client key to authenticate with; `None` uses the keys
    /// marked default.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub key_id: Option<SshClientKeyId>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct SshTargetCertificateAuth {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    #[schemars(length(min = 1, max = 64), pattern(r"^[A-Za-z0-9._-]+$"))]
    pub backend: String,

    /// Mount of the SSH secrets engine
    #[serde(default = "_default_ssh_ca_mount")]
    #[oai(
        default = "_default_ssh_ca_mount",
        validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$")
    )]
    #[schemars(length(min = 1, max = 255), pattern(r"^[A-Za-z0-9_-]+$"))]
    pub mount: String,

    /// Signing role
    #[oai(validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$"))]
    #[schemars(length(min = 1, max = 255), pattern(r"^[A-Za-z0-9_-]+$"))]
    pub role: String,
}

impl Default for SshTargetCertificateAuth {
    fn default() -> Self {
        Self {
            backend: String::new(),
            mount: _default_ssh_ca_mount(),
            role: String::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct SshTargetIamRoleAuth {}

impl Default for SSHTargetAuth {
    fn default() -> Self {
        Self::PublicKey(SshTargetPublicKeyAuth::default())
    }
}

/// Why a target's `path_allowlist` refuses a request.
#[derive(Debug, PartialEq, Eq)]
pub enum AllowlistRefusal {
    /// The path is not listed: 403.
    Path,
    /// The path is listed but the method is not GET or HEAD: 405.
    Method,
}

/// A `path_allowlist` or `websocket_paths` entry that no request could match,
/// or that a reader would take to match more than it does.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("entry {entry:?} must start with `/` and hold no `?`, `#`, `%` or `//`")]
pub struct InvalidPathEntry {
    /// The option that holds the entry.
    pub option: &'static str,
    pub entry: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetHTTPOptions {
    #[serde(default = "_default_empty_string")]
    pub url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub headers: HashMap<String, String>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// When `true`, the target is served on its own host (`external_host`)
    /// without a Warpgate login. An anonymous visitor is proxied with no
    /// identity headers, on a session that is never stored; an API or admin
    /// token is refused with 401. A target that requires admin approval is not
    /// served this way, and neither is one with no host of its own. Turning
    /// this off ends the requests it let through. Default `false`.
    // `#[oai(default)]` so that the OpenAPI schema does not make it required.
    #[serde(default)]
    #[oai(default)]
    pub public: bool,

    /// When `true`, one WebSocket at a time is served on this target,
    /// whatever its path: a second signed-in user is refused with 409, and
    /// the same user opening another socket replaces the first.
    #[serde(default)]
    #[oai(default)]
    pub single_websocket: bool,

    /// When set, the proxy forwards a request to this target only if its
    /// path equals one of these entries exactly, byte for byte: nothing is
    /// decoded or normalised, so any other spelling is refused with 403. The
    /// match is on the path alone; the query string is ignored. Only GET and
    /// HEAD are forwarded (a WebSocket upgrade is a GET); any other method is
    /// refused with 405. Each entry starts with `/` and holds no `?`, `#`,
    /// `%` or `//`. Default unset: every path and method is forwarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_allowlist: Option<Vec<String>>,

    /// The only paths a WebSocket upgrade is served on, matched exactly as
    /// `path_allowlist` is. When `path_allowlist` is set and this is unset, no
    /// upgrade is served at all, so a route the upstream adds later is refused
    /// without anyone listing it. A path here needs no `path_allowlist` entry;
    /// a plain request to it still does. Same entry rules. Default unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket_paths: Option<Vec<String>>,

    /// When `true`, every request Warpgate proxies to this target on a signed-in
    /// session carries a short-lived signed statement of who the session is and
    /// when it last did single sign-on (header `x-warpgate-session-freshness`).
    /// Two cases get none: a target bound to a host (`external_host` set)
    /// outside Warpgate's own host and its subdomains (where the session
    /// cookie is sent), and a ticket session (a ticket is a credential for one
    /// target, not a sign-in).
    /// The keys that verify it are published at `/@warpgate/api/statement-keys`.
    /// Default `false`.
    // `#[oai(default)]` so that the OpenAPI schema does not make it required.
    #[serde(default)]
    #[oai(default)]
    pub signed_statement: bool,

    /// Absolute path of a Unix socket to reach the target through, in place
    /// of a TCP connection to the host in `url`, which still gives the `Host`
    /// header and the scheme. Only served when `http.plain_http_on_loopback`
    /// is on. At each connection the socket and its directory must be owned
    /// by the account Warpgate runs as, the directory must not be accessible
    /// to group or others (mode 0700), and neither may be a symlink. Every
    /// directory above it must be a real directory (the path may not go
    /// through a symlink) owned by root or that account, and writable by
    /// group or others only when root-owned and sticky, as `/tmp` is. For
    /// WebSocket requests the process serving the socket must also run as
    /// that account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,

    /// Lets this target sign its user out of Warpgate as a whole, and names
    /// the page the browser comes back to: switch and return page in one.
    /// When set, a form on the target's own host (`external_host`) may post to
    /// `/@warpgate/api/auth/sign-out`, which ends the sign-in the session
    /// there came from, on every host, and by default the one at the SSO
    /// provider too. Only for a target that is a trusted application of the
    /// gateway's operator, never for one that shows people's own content: any
    /// page on its host can then sign the user out. A path that starts with a
    /// single `/` and holds no `\`, `?`, `#`, `%`, whitespace or control
    /// character. Default unset: off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_out_return: Option<String>,
}

/// A `sign_out_return` that is not a plain path on the target's own host.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "`sign_out_return` must start with a single `/` and hold no `\\`, `?`, `#`, `%`, whitespace or control character"
)]
pub struct InvalidSignOutReturn;

impl TargetHTTPOptions {
    /// Whether a request may be forwarded. An upgrade must be on a
    /// `websocket_paths` entry when that is set, or when `path_allowlist` is
    /// set (then an unset `websocket_paths` serves no upgrade). With a
    /// `path_allowlist`, any other request must be on one of its entries.
    /// With a `path_allowlist`, only GET and HEAD are forwarded (an upgrade is
    /// a GET). Matches are exact on the path alone (no query, no decoding).
    pub fn check_request(
        &self,
        method: &str,
        path: &str,
        is_upgrade: bool,
    ) -> Result<(), AllowlistRefusal> {
        let listed = |entries: Option<&Vec<String>>| {
            entries.is_some_and(|e| e.iter().any(|entry| entry == path))
        };
        if is_upgrade {
            if (self.websocket_paths.is_some() || self.path_allowlist.is_some())
                && !listed(self.websocket_paths.as_ref())
            {
                return Err(AllowlistRefusal::Path);
            }
        } else if self.path_allowlist.is_some() && !listed(self.path_allowlist.as_ref()) {
            return Err(AllowlistRefusal::Path);
        }
        if self.path_allowlist.is_some() && method != "GET" && method != "HEAD" {
            return Err(AllowlistRefusal::Method);
        }
        Ok(())
    }

    /// Refuses a `sign_out_return` that could lead off the host or carry more
    /// than a path.
    pub fn check_sign_out_return(&self) -> Result<(), InvalidSignOutReturn> {
        match &self.sign_out_return {
            Some(path) if !is_plain_return_path(path) => Err(InvalidSignOutReturn),
            _ => Ok(()),
        }
    }

    /// The page to return to after a sign-out, when the target has that option
    /// on. A stored value that would be refused on save counts as unset.
    pub fn sign_out_return_path(&self) -> Option<&str> {
        self.sign_out_return
            .as_deref()
            .filter(|path| is_plain_return_path(path))
    }

    /// Whether a configured header is in the `x-warpgate-` family, which is
    /// Warpgate's own (identity headers, the session statement), in any letter
    /// case.
    pub fn sets_reserved_header(&self) -> bool {
        self.headers
            .keys()
            .any(|name| name.trim().to_ascii_lowercase().starts_with("x-warpgate-"))
    }

    /// Refuses a `path_allowlist` or `websocket_paths` entry that does not
    /// start with `/` or holds `?`, `#`, `%` or `//`.
    pub fn check_path_allowlist(&self) -> Result<(), InvalidPathEntry> {
        for (option, list) in [
            ("path_allowlist", &self.path_allowlist),
            ("websocket_paths", &self.websocket_paths),
        ] {
            for entry in list.iter().flatten() {
                if !entry.starts_with('/')
                    || entry.contains(['?', '#', '%'])
                    || entry.contains("//")
                {
                    return Err(InvalidPathEntry {
                        option,
                        entry: entry.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

fn is_plain_return_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(|c: char| {
            matches!(c, '\\' | '?' | '#' | '%') || c.is_whitespace() || c.is_control()
        })
}

/// The longest Unix socket path the platform can connect to, in bytes:
/// `sockaddr_un.sun_path` (104 on macOS and the BSDs, 108 on Linux) less its
/// terminating NUL.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub const UNIX_SOCKET_PATH_MAX: usize = 103;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
pub const UNIX_SOCKET_PATH_MAX: usize = 107;

/// A Unix socket path must be absolute and free of `..`, so the directory
/// that is checked is the one the socket is reached through, and short
/// enough to connect to ([`UNIX_SOCKET_PATH_MAX`]), so an over-long path is
/// refused when the target is saved rather than at each connection.
pub fn check_unix_socket_path(path: &str) -> Result<(), String> {
    if path.len() > UNIX_SOCKET_PATH_MAX {
        return Err(format!(
            "`unix_socket` is {} bytes; socket paths here may be at most {UNIX_SOCKET_PATH_MAX}",
            path.len()
        ));
    }
    let path = std::path::Path::new(path);
    if !path.is_absolute() {
        return Err("`unix_socket` must be an absolute path".into());
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err("`unix_socket` must not contain `..`".into());
    }
    if path.file_name().is_none() {
        return Err("`unix_socket` must name a socket file".into());
    }
    Ok(())
}

// `#[serde(default)]` sits on the container, not on each field, so that
// `Default` is the single source for both an absent `tls` block and an absent
// key inside a present one. Spelling the two separately is how `verify` came to
// mean `false` for an omitted block and `true` for an empty one. Kept as a plain
// comment: a doc comment here would surface in the OpenAPI schema.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(default)]
pub struct Tls {
    pub mode: TlsMode,
    pub verify: bool,
    pub crypto_level: TlsCryptoLevel,
}

// The API form of `Tls`. A request may omit `crypto_level`. The field is an `Option` and not
// `#[oai(default)]`: a default wraps the enum reference in `allOf`, which client generators mistype
#[derive(Object)]
#[oai(rename = "Tls")]
struct ApiTls {
    mode: TlsMode,
    verify: bool,
    // To be required in 0.32.
    crypto_level: Option<TlsCryptoLevel>,
}

impl From<ApiTls> for Tls {
    fn from(tls: ApiTls) -> Self {
        Self {
            mode: tls.mode,
            verify: tls.verify,
            crypto_level: tls.crypto_level.unwrap_or_default(),
        }
    }
}

impl From<Tls> for ApiTls {
    fn from(tls: Tls) -> Self {
        Self {
            mode: tls.mode,
            verify: tls.verify,
            crypto_level: Some(tls.crypto_level),
        }
    }
}

openapi_object_via!(Tls, ApiTls);

impl Default for Tls {
    fn default() -> Self {
        Self {
            mode: TlsMode::default(),
            // A target that says nothing about certificate checking is not
            // asking for it to be off.
            verify: true,
            crypto_level: TlsCryptoLevel::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum DatabaseTargetAuth {
    #[serde(rename = "password")]
    Password(DatabaseTargetPasswordAuth),
    #[serde(rename = "iam_role")]
    IamRole(DatabaseTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct DatabaseTargetPasswordAuth {
    #[serde(default)]
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct DatabaseTargetIamRoleAuth {}

impl Default for DatabaseTargetAuth {
    fn default() -> Self {
        Self::Password(DatabaseTargetPasswordAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetMySqlOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_mysql_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub auth: DatabaseTargetAuth,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub default_database_name: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum PostgresProtocolVersion {
    #[serde(rename = "3.0")]
    #[oai(rename = "3.0")]
    V3_0,
    #[default]
    #[serde(rename = "3.2")]
    #[oai(rename = "3.2")]
    V3_2,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetPostgresOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_postgres_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub auth: DatabaseTargetAuth,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default = "_default_postgres_idle_timeout_str")]
    pub idle_timeout: Option<String>,

    #[serde(default)]
    pub default_database_name: Option<String>,

    #[serde(default)]
    pub protocol_version: PostgresProtocolVersion,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetVncOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_vnc_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default)]
    pub auth: VncTargetAuth,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum VncTargetAuth {
    #[serde(rename = "none")]
    None(VncTargetNoneAuth),
    #[serde(rename = "password")]
    Password(VncTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct VncTargetNoneAuth {}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct VncTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

impl Default for VncTargetAuth {
    fn default() -> Self {
        Self::None(VncTargetNoneAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Enum, Default, JsonSchema)]
pub enum RdpTargetCompression {
    #[default]
    #[serde(rename = "remotefx")]
    #[oai(rename = "remotefx")]
    RemoteFX,
    #[serde(rename = "lossless")]
    #[oai(rename = "lossless")]
    Lossless,
    /// MS-RDPEGFX
    #[serde(rename = "graphics_pipeline")]
    #[oai(rename = "graphics_pipeline")]
    GraphicsPipeline,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetRdpOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_rdp_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub domain: Option<String>,

    /// Kerberos KDC for network-level authentication: `tcp://dc:88`, `udp://dc:88`
    /// or a KDC proxy `https://` URL. When set, CredSSP negotiates Kerberos (falling
    /// back to NTLM), which accounts barred from NTLM (Protected Users) require.
    /// The target host must then be a name matching its `TERMSRV/` SPN, not an IP.
    /// A post-quantum only crypto level refuses every KDC except an `https://` proxy.
    #[serde(default)]
    #[oai(validator(max_length = 2048, pattern = r"^$|^(tcp|udp|https?)://.+"))]
    #[schemars(length(max = 2048), pattern(r"^$|^(tcp|udp|https?)://.+"))]
    pub kdc_url: Option<String>,

    #[serde(default)]
    pub auth: RdpTargetAuth,

    /// Verify the RDP server's TLS certificate against the system root store.
    /// RDP servers commonly use self-signed certificates, so this is off by default.
    #[serde(default)]
    pub verify_tls: bool,

    #[serde(default)]
    pub compression: RdpTargetCompression,

    /// Show the target's own sign-in screen instead of logging on automatically.
    /// The stored credentials still pass network-level authentication (CredSSP).
    #[serde(default)]
    pub interactive_logon: bool,

    // TLS compatibility/security profile used for the target-facing RDP connection.
    // Kept as a plain comment so OpenAPI emits a direct enum reference. A field
    // description wraps the enum in allOf, which typescript-fetch misgenerates.
    #[serde(default)]
    pub tls_security: RdpTlsSecurity,

    // `None` is `Normal`
    #[serde(default)]
    pub crypto_level: Option<TlsCryptoLevel>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum RdpTlsSecurity {
    /// ~ Windows 2016/10
    #[serde(rename = "tls_1_2")]
    #[default]
    Tls12,
    /// ~ Windows 2012/8
    #[serde(rename = "tls_1_2_with_legacy_ciphers")]
    Tls12WithLegacyCiphers,
    /// ~ Windows 2008/Vista
    #[serde(rename = "tls_1_0_unsafe")]
    Tls10Unsafe,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RdpTargetAuth {
    #[serde(rename = "password")]
    Password(RdpTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct RdpTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

impl Default for RdpTargetAuth {
    fn default() -> Self {
        Self::Password(RdpTargetPasswordAuth {
            password: MaybeSecretRef::default(),
        })
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetKubernetesOptions {
    #[serde(default = "_default_empty_string")]
    pub cluster_url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub auth: KubernetesTargetAuth,

    // What reaches the cluster as `Impersonate-*` headers. Plain comment: a
    // field description wraps the enum in allOf, which typescript-fetch
    // misgenerates.
    #[serde(default)]
    pub impersonation: KubernetesImpersonation,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum KubernetesImpersonation {
    /// Client-supplied impersonation headers are dropped
    #[serde(rename = "off")]
    #[default]
    Off,
    /// Client-supplied impersonation headers are forwarded as-is
    #[serde(rename = "allow_all")]
    AllowAll,
    /// `Impersonate-User` is set to the Warpgate username; client-supplied
    /// impersonation headers are dropped
    #[serde(rename = "warpgate_username")]
    WarpgateUsername,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum KubernetesTargetAuth {
    #[serde(rename = "token")]
    Token(KubernetesTargetTokenAuth),
    #[serde(rename = "certificate")]
    Certificate(KubernetesTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(KubernetesTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct KubernetesTargetTokenAuth {
    pub token: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct KubernetesTargetIamRoleAuth {}

impl Default for KubernetesTargetAuth {
    fn default() -> Self {
        Self::Certificate(KubernetesTargetCertificateAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct Target {
    #[serde(default)]
    pub id: TargetId,
    pub name: String,
    pub description: String,
    #[serde(default = "_default_empty_vec")]
    pub allow_roles: Vec<String>,
    #[serde(flatten)]
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<TargetGroupId>,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    pub ticket_max_uses: Option<i16>,
    #[serde(default)]
    pub provider: Option<ProviderId>,
}

// The admin API's request body for creating or updating a target. GitOps
// resource files are parsed through it too, which applies the same validators.
// Not a doc comment: poem would copy one into the OpenAPI schema.
#[derive(Object)]
pub struct TargetDataRequest {
    pub name: String,
    pub description: Option<String>,
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<TargetGroupId>,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_uses: Option<i16>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[oai(discriminator_name = "kind", one_of)]
pub enum TargetOptions {
    #[serde(rename = "ssh")]
    Ssh(TargetSSHOptions),
    #[serde(rename = "http")]
    Http(TargetHTTPOptions),
    #[serde(rename = "kubernetes")]
    Kubernetes(TargetKubernetesOptions),
    #[serde(rename = "mysql")]
    MySql(TargetMySqlOptions),
    #[serde(rename = "postgres")]
    Postgres(TargetPostgresOptions),
    #[serde(rename = "vnc")]
    Vnc(TargetVncOptions),
    #[serde(rename = "rdp")]
    Rdp(TargetRdpOptions),
}

impl TargetOptions {
    /// Whether the target acts under the name of the Warpgate user
    /// ([`KubernetesImpersonation::WarpgateUsername`]). A ticket opens such a
    /// target, and keeps a session on it open, only while the user it stands
    /// for may use the target by a role of their own.
    #[must_use]
    pub fn acts_as_the_user(&self) -> bool {
        matches!(
            self,
            Self::Kubernetes(options)
                if options.impersonation == KubernetesImpersonation::WarpgateUsername
        )
    }

    /// Resolve global policy overrides before using these options for a real connection.
    #[must_use]
    pub fn for_connection(mut self, policy: &PostQuantumPolicy) -> Self {
        let required = policy.targets.contains(self.protocol());
        match &mut self {
            Self::Ssh(options) => {
                if required {
                    options.crypto_level = SshCryptoLevel::PostQuantumOnly;
                }
            }
            Self::Http(TargetHTTPOptions { tls, .. })
            | Self::Kubernetes(TargetKubernetesOptions { tls, .. })
            | Self::MySql(TargetMySqlOptions { tls, .. })
            | Self::Postgres(TargetPostgresOptions { tls, .. }) => {
                if required {
                    tls.crypto_level = TlsCryptoLevel::PostQuantumOnly;
                }
                if tls.crypto_level == TlsCryptoLevel::PostQuantumOnly {
                    tls.mode = TlsMode::Required;
                }
            }
            Self::Rdp(options) => {
                if required {
                    options.crypto_level = Some(TlsCryptoLevel::PostQuantumOnly);
                }
                if options.crypto_level == Some(TlsCryptoLevel::PostQuantumOnly) {
                    options.tls_security = RdpTlsSecurity::Tls12;
                }
            }
            Self::Vnc(_) => {}
        }
        self
    }

    /// Every external secret reference among the credentials
    pub fn secret_references(&self) -> Vec<SecretRef> {
        self.clone()
            .secrets_mut()
            .into_iter()
            .filter_map(|s| s.as_reference().cloned())
            .collect()
    }

    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Ssh(_) => Protocol::Ssh,
            Self::Http(_) => Protocol::Http,
            Self::Kubernetes(_) => Protocol::Kubernetes,
            Self::MySql(_) => Protocol::MySql,
            Self::Postgres(_) => Protocol::Postgres,
            Self::Vnc(_) => Protocol::Vnc,
            Self::Rdp(_) => Protocol::Rdp,
        }
    }

    // both used for connection instructions

    pub fn external_host(&self) -> Option<&str> {
        match self {
            Self::Http(options) => options.external_host.as_deref(),
            _ => None,
        }
    }

    pub fn default_database_name(&self) -> Option<&str> {
        match self {
            Self::MySql(options) => options.default_database_name.as_deref(),
            Self::Postgres(options) => options.default_database_name.as_deref(),
            _ => None,
        }
    }
}

/// List refs to all credential slots of a target
pub trait TargetSecrets {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef>;
}

impl TargetSecrets for TargetSSHOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            SSHTargetAuth::Password(auth) => vec![&mut auth.password],
            SSHTargetAuth::PublicKey(_)
            | SSHTargetAuth::Certificate(_)
            | SSHTargetAuth::IamRole(_) => vec![],
        }
    }
}

impl TargetSSHOptions {
    fn redact_credentials(&mut self) {
        // the injected environment can carry secrets/tokens, as HTTP headers can
        if let Some(env) = &mut self.env {
            env.values_mut().for_each(String::clear);
        }
    }
}

impl TargetSecrets for TargetHTTPOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        vec![]
    }
}

impl TargetHTTPOptions {
    /// Refuses a `unix_socket` that cannot be served: when the HTTP listener
    /// is not in loopback mode, or when the path is not absolute or has `..`
    /// in it. The socket file itself is checked at each connection.
    pub fn check_unix_socket(&self, plain_http_on_loopback: bool) -> Result<(), String> {
        let Some(path) = &self.unix_socket else {
            return Ok(());
        };
        if !plain_http_on_loopback {
            return Err(
                "`unix_socket` is only served when `http.plain_http_on_loopback` is on".into(),
            );
        }
        check_unix_socket_path(path)
    }

    fn redact_credentials(&mut self) {
        // redact secrets/tokens that might be passed via headers
        self.headers.values_mut().for_each(String::clear);
        // redact auth from the URL
        let Some(mut url) = url::Url::parse(&self.url).ok().filter(url::Url::has_host) else {
            self.url.clear();
            return;
        };
        // Only a URL with credentials is rewritten. `Url` normalizes its
        // output, and the GitOps plan treats every field that redaction
        // changes as a credential.
        if !url.username().is_empty() || url.password().is_some() {
            // Infallible once the URL has a host
            let _ = url.set_username("");
            let _ = url.set_password(None);
            self.url = url.into();
        }
    }
}

impl TargetSecrets for TargetKubernetesOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            KubernetesTargetAuth::Token(auth) => vec![&mut auth.token],
            KubernetesTargetAuth::Certificate(auth) => vec![&mut auth.private_key],
            KubernetesTargetAuth::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for DatabaseTargetAuth {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match self {
            Self::Password(auth) => vec![&mut auth.password],
            Self::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetMySqlOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.secrets_mut()
    }
}

impl TargetSecrets for TargetPostgresOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.secrets_mut()
    }
}

impl TargetSecrets for TargetVncOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            VncTargetAuth::Password(auth) => vec![&mut auth.password],
            VncTargetAuth::None(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetRdpOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        let RdpTargetAuth::Password(auth) = &mut self.auth;
        vec![&mut auth.password]
    }
}

impl TargetSecrets for TargetOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match self {
            Self::Ssh(o) => o.secrets_mut(),
            Self::Http(o) => o.secrets_mut(),
            Self::Kubernetes(o) => o.secrets_mut(),
            Self::MySql(o) => o.secrets_mut(),
            Self::Postgres(o) => o.secrets_mut(),
            Self::Vnc(o) => o.secrets_mut(),
            Self::Rdp(o) => o.secrets_mut(),
        }
    }
}

impl StoredSecrets for TargetOptions {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.secrets_mut()
            .into_iter()
            .filter_map(|slot| {
                // Only looks like a reference; it may be a legacy plaintext password
                if let MaybeSecretRef::Malformed(raw) = slot {
                    *slot = MaybeSecretRef::Inline(std::mem::take(raw).into());
                }
                slot.inline_mut()
            })
            .collect()
    }

    fn redact(&mut self) {
        for secret in self.stored_secrets_mut() {
            *secret = StoredSecret::default();
        }
        match self {
            Self::Ssh(options) => options.redact_credentials(),
            Self::Http(options) => options.redact_credentials(),
            _ => {}
        }
    }
}

impl StoredSecrets for Target {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.options.stored_secrets_mut()
    }

    fn redact(&mut self) {
        self.options.redact();
    }
}

#[cfg(test)]
mod reserved_header_tests {
    use super::*;

    #[test]
    fn x_warpgate_header_names_are_reserved_in_any_letter_case() {
        let sets_reserved = |headers: &[&str]| {
            let headers: HashMap<_, _> = headers.iter().map(|name| (*name, "v")).collect();
            serde_json::from_value::<TargetHTTPOptions>(
                serde_json::json!({"url": "http://h", "headers": headers}),
            )
            .unwrap()
            .sets_reserved_header()
        };
        for name in [
            "x-warpgate-session-freshness",
            "X-Warpgate-Session-Freshness",
            "X-WARPGATE-USERNAME",
            "x-warpgate-anything",
        ] {
            assert!(sets_reserved(&[name, "X-Other"]), "{name}");
        }
        for name in ["x-warpgated", "authorization", "x-backend-token"] {
            assert!(!sets_reserved(&[name]), "{name}");
        }
        assert!(!sets_reserved(&[]));
    }
}

#[cfg(test)]
mod path_allowlist_tests {
    use super::*;

    fn options(entries: Option<&[&str]>) -> TargetHTTPOptions {
        serde_json::from_value(serde_json::json!({
            "url": "http://app.local",
            "path_allowlist": entries,
        }))
        .unwrap()
    }

    #[test]
    fn only_an_exact_entry_is_allowed() {
        let allowed = options(Some(&["/ws"]));
        assert_eq!(allowed.check_request("GET", "/ws", false), Ok(()));
        for path in ["//ws", "/ws/", "/%77s", "/ws;x", "/screenshot", "/WS", ""] {
            assert_eq!(
                allowed.check_request("GET", path, false),
                Err(AllowlistRefusal::Path),
                "{path}"
            );
        }
        // No allowlist: everything passes. An empty one: nothing does.
        assert_eq!(
            options(None).check_request("POST", "/screenshot", false),
            Ok(())
        );
        assert_eq!(
            options(Some(&[])).check_request("GET", "/ws", false),
            Err(AllowlistRefusal::Path)
        );
    }

    /// The match is on the path alone: a request's query never reaches it.
    #[test]
    fn the_query_is_ignored() {
        let allowed = options(Some(&["/client.js"]));
        let uri: poem::http::Uri = "/client.js?v=1".parse().unwrap();
        assert_eq!(allowed.check_request("GET", uri.path(), false), Ok(()));
        let uri: poem::http::Uri = "/screenshot?x=/client.js".parse().unwrap();
        assert_eq!(
            allowed.check_request("GET", uri.path(), false),
            Err(AllowlistRefusal::Path)
        );
    }

    #[test]
    fn only_get_and_head_are_forwarded() {
        let allowed = options(Some(&["/ws"]));
        assert_eq!(allowed.check_request("HEAD", "/ws", false), Ok(()));
        for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            assert_eq!(
                allowed.check_request(method, "/ws", false),
                Err(AllowlistRefusal::Method),
                "{method}"
            );
        }
        // An unlisted path is refused as a path whatever the method.
        assert_eq!(
            allowed.check_request("POST", "/other", false),
            Err(AllowlistRefusal::Path)
        );
    }

    fn ws_options(allow: Option<&[&str]>, ws: Option<&[&str]>) -> TargetHTTPOptions {
        serde_json::from_value(serde_json::json!({
            "url": "http://app.local",
            "path_allowlist": allow,
            "websocket_paths": ws,
        }))
        .unwrap()
    }

    /// An upgrade is served only on a `websocket_paths` entry once either
    /// list is set; a listed static path does not admit an upgrade.
    #[test]
    fn an_upgrade_is_served_only_on_a_websocket_path() {
        let desktop = ws_options(Some(&["/", "/client.js"]), Some(&["/ws"]));
        assert_eq!(desktop.check_request("GET", "/ws", true), Ok(()));
        for path in ["/", "/client.js", "//ws", "/ws/", "/%77s", "/other"] {
            assert_eq!(
                desktop.check_request("GET", path, true),
                Err(AllowlistRefusal::Path),
                "{path}"
            );
        }
        // A plain request to the socket path needs its own allowlist entry.
        assert_eq!(
            desktop.check_request("GET", "/ws", false),
            Err(AllowlistRefusal::Path)
        );
        // An allowlist with no websocket_paths serves no upgrade at all.
        let no_ws = ws_options(Some(&["/ws"]), None);
        assert_eq!(
            no_ws.check_request("GET", "/ws", true),
            Err(AllowlistRefusal::Path)
        );
        // websocket_paths alone restricts upgrades and nothing else.
        let ws_only = ws_options(None, Some(&["/ws"]));
        assert_eq!(ws_only.check_request("GET", "/ws", true), Ok(()));
        assert_eq!(
            ws_only.check_request("GET", "/other", true),
            Err(AllowlistRefusal::Path)
        );
        assert_eq!(ws_only.check_request("POST", "/other", false), Ok(()));
        // Neither set: upgrades anywhere, as before.
        assert_eq!(
            ws_options(None, None).check_request("GET", "/any", true),
            Ok(())
        );
        // The method rule holds for an upgrade too.
        assert_eq!(
            desktop.check_request("POST", "/ws", true),
            Err(AllowlistRefusal::Method)
        );
        assert!(
            ws_options(None, Some(&["//ws"]))
                .check_path_allowlist()
                .is_err()
        );
    }

    #[test]
    fn bad_entries_are_refused() {
        assert!(
            options(Some(&["/ws", "/a/b"]))
                .check_path_allowlist()
                .is_ok()
        );
        assert!(options(None).check_path_allowlist().is_ok());
        for entry in ["ws", "", "/ws?x", "/ws#x", "/%77s", "//ws", "/a//b"] {
            assert!(
                options(Some(&[entry])).check_path_allowlist().is_err(),
                "{entry}"
            );
        }
    }

    #[test]
    fn defaults_to_unset_and_round_trips() {
        let plain: TargetHTTPOptions =
            serde_json::from_value(serde_json::json!({"url": "http://app.local"})).unwrap();
        assert_eq!(plain.path_allowlist, None);
        let json = serde_json::to_value(options(Some(&["/ws"]))).unwrap();
        assert_eq!(json["path_allowlist"], serde_json::json!(["/ws"]));
    }
}

#[cfg(test)]
mod single_websocket_tests {
    use super::*;

    #[test]
    fn deserializes_public_default_false() {
        let options: TargetHTTPOptions =
            serde_json::from_value(serde_json::json!({"url": "http://app.local"})).unwrap();
        assert!(!options.public);
    }

    #[test]
    fn deserializes_public_explicit_true() {
        let options: TargetHTTPOptions =
            serde_json::from_value(serde_json::json!({"url": "http://app.local", "public": true}))
                .unwrap();
        assert!(options.public);
    }

    #[test]
    fn single_websocket_defaults_to_off_and_round_trips() {
        let plain: TargetHTTPOptions =
            serde_json::from_value(serde_json::json!({"url": "http://app.local"})).unwrap();
        assert!(!plain.single_websocket);

        let on: TargetHTTPOptions = serde_json::from_value(
            serde_json::json!({"url": "http://app.local", "single_websocket": true}),
        )
        .unwrap();
        assert!(on.single_websocket);
        assert_eq!(serde_json::to_value(&on).unwrap()["single_websocket"], true);
    }
}

#[cfg(test)]
mod tests {

    use serde_json::json;

    use super::{
        DatabaseTargetAuth, DatabaseTargetIamRoleAuth, DatabaseTargetPasswordAuth, MaybeSecretRef,
        PostQuantumPolicy, PostgresProtocolVersion, Protocol, RdpTargetCompression, RdpTlsSecurity,
        SSHTargetAuth, SecretRef, SshCryptoLevel, SshTargetCertificateAuth, SshTargetIamRoleAuth,
        SshTargetPasswordAuth, SshTargetPublicKeyAuth, Target, TargetHTTPOptions,
        TargetKubernetesOptions, TargetMySqlOptions, TargetOptions, TargetPostgresOptions,
        TargetRdpOptions, TargetSSHOptions, Tls, TlsCryptoLevel, TlsMode,
    };
    use crate::{PostQuantumTargetProtocol, StoredSecrets};

    const REFERENCE: &str = "secret://vault-prod/secret/db#password";

    fn ssh_options(auth: SSHTargetAuth) -> TargetOptions {
        let mut options: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        options.auth = auth;
        TargetOptions::Ssh(options)
    }

    fn reference() -> MaybeSecretRef {
        SecretRef {
            backend: "vault-prod".into(),
            mount: "secret".into(),
            path: "db".into(),
            field: "password".into(),
        }
        .into()
    }

    fn db_password_auth(password: MaybeSecretRef) -> DatabaseTargetAuth {
        DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password })
    }

    #[test]
    fn password_references_are_collected() {
        let ssh = ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
            password: reference(),
        }));
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth = db_password_auth(reference());
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth = db_password_auth(reference());

        for options in [
            ssh,
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
        ] {
            let refs = options.secret_references();
            assert_eq!(refs.len(), 1);
            assert_eq!(refs[0].to_string(), REFERENCE);
        }
    }

    #[test]
    fn inline_and_non_password_credentials_are_not_references() {
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth = DatabaseTargetAuth::IamRole(DatabaseTargetIamRoleAuth::default());
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth = db_password_auth(MaybeSecretRef::default());
        let cases = [
            ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
                password: MaybeSecretRef::default(),
            })),
            ssh_options(SSHTargetAuth::PublicKey(SshTargetPublicKeyAuth::default())),
            ssh_options(SSHTargetAuth::Certificate(
                SshTargetCertificateAuth::default(),
            )),
            ssh_options(SSHTargetAuth::IamRole(SshTargetIamRoleAuth::default())),
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
            TargetOptions::Http(serde_json::from_str(r#"{"url":"http://x"}"#).unwrap()),
            TargetOptions::Kubernetes(serde_json::from_str("{}").unwrap()),
        ];
        for options in cases {
            assert!(options.secret_references().is_empty());
        }
    }

    /// A reference names where a credential lives; encrypting or blanking it
    /// would hide which backend a target uses from both the UI and the resolver.
    #[test]
    fn references_are_not_stored_secrets() {
        let mut options = ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
            password: reference(),
        }));
        let original = options.clone();

        assert!(options.stored_secrets_mut().is_empty());
        assert!(!options.reencrypt_all().unwrap());
        options.redact();
        assert_eq!(options, original);
    }

    /// These fields stopped being `Option`, and m00087 drops the explicit nulls
    /// left behind rather than translating them. Their defaults therefore have to
    /// keep producing what the old `unwrap_or` did.
    #[test]
    fn an_omitted_field_defaults_to_what_the_option_fell_back_to() {
        let ssh: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        let http: TargetHTTPOptions = serde_json::from_str(r#"{"url":"http://t"}"#).unwrap();
        let mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        let postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        let rdp: TargetRdpOptions = serde_json::from_str("{}").unwrap();

        assert_eq!(ssh.crypto_level, SshCryptoLevel::Modern);
        assert!(http.headers.is_empty());
        assert_eq!(postgres.protocol_version, PostgresProtocolVersion::V3_2);
        assert_eq!(rdp.compression, RdpTargetCompression::RemoteFX);
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
        let empty_password = DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth::default());
        assert_eq!(mysql.auth, empty_password);
        assert_eq!(postgres.auth, empty_password);
    }

    /// Registering an SSH target through the admin API: `allow_insecure_algos`
    /// absent or null is accepted and means false (it was an `Option<bool>`
    /// before 0.29.1), and true still means true.
    #[test]
    fn ssh_allow_insecure_algos_absent_or_null_registers_as_false() {
        use poem_openapi::types::ParseFromJSON;

        let register = |allow_insecure_algos: Option<serde_json::Value>| {
            let mut body = json!({
                "kind": "Ssh",
                "host": "h",
                "port": 22,
                "username": "u",
                "auth": {"kind": "PublicKey"},
            });
            if let Some(value) = allow_insecure_algos {
                body["allow_insecure_algos"] = value;
            }
            let parsed = TargetOptions::parse_from_json(Some(body))
                .unwrap_or_else(|error| panic!("refused: {}", error.message()));
            let TargetOptions::Ssh(ssh) = parsed else {
                panic!("not an SSH target: {parsed:?}");
            };
            ssh.crypto_level
        };

        assert_eq!(register(None), SshCryptoLevel::Modern);
        assert_eq!(register(Some(json!(null))), SshCryptoLevel::Modern);
        assert_eq!(register(Some(json!(false))), SshCryptoLevel::Modern);
        assert_eq!(register(Some(json!(true))), SshCryptoLevel::AllowLegacy);
    }

    /// The same rule through serde, which reads the options column and the
    /// config file.
    #[test]
    fn ssh_allow_insecure_algos_absent_or_null_deserializes_as_false() {
        for (options, expected) in [
            (json!({"host": "h"}), SshCryptoLevel::Modern),
            (
                json!({"host": "h", "allow_insecure_algos": null}),
                SshCryptoLevel::Modern,
            ),
            (
                json!({"host": "h", "allow_insecure_algos": false}),
                SshCryptoLevel::Modern,
            ),
            (
                json!({"host": "h", "allow_insecure_algos": true}),
                SshCryptoLevel::AllowLegacy,
            ),
        ] {
            assert_eq!(
                ssh_from(options.clone()).crypto_level,
                expected,
                "{options}"
            );

            // A stored row: the options under their kind.
            let row = json!({ "ssh": options });
            let stored: TargetOptions = serde_json::from_value(row.clone())
                .unwrap_or_else(|error| panic!("{row} refused: {error}"));
            let TargetOptions::Ssh(ssh) = stored else {
                panic!("not an SSH target: {stored:?}");
            };
            assert_eq!(ssh.crypto_level, expected, "{row}");
        }
    }

    fn ssh_from(json: serde_json::Value) -> TargetSSHOptions {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn crypto_level_falls_back_to_the_boolean_it_superseded() {
        use SshCryptoLevel::{AllowLegacy, Modern, PostQuantumOnly};
        let level = |json| ssh_from(json).crypto_level;

        assert_eq!(
            level(json!({"host": "h", "allow_insecure_algos": true})),
            AllowLegacy
        );
        assert_eq!(
            level(json!({"host": "h", "allow_insecure_algos": false})),
            Modern
        );
        assert_eq!(
            level(
                json!({"host": "h", "allow_insecure_algos": true, "crypto_level": "post_quantum_only"})
            ),
            PostQuantumOnly
        );
        assert_eq!(
            level(
                json!({"host": "h", "allow_insecure_algos": false, "crypto_level": "allow_legacy"})
            ),
            AllowLegacy
        );
    }

    /// A node that predates `crypto_level` reads only the boolean, and GitOps
    /// accepts exactly the keys a parsed resource serializes back.
    #[test]
    fn serialized_options_keep_the_boolean_in_step_with_the_level() {
        for (level, name, boolean) in [
            (SshCryptoLevel::AllowLegacy, "allow_legacy", true),
            (SshCryptoLevel::Modern, "modern", false),
            (SshCryptoLevel::PostQuantumOnly, "post_quantum_only", false),
        ] {
            let mut options = ssh_from(json!({"host": "h"}));
            options.crypto_level = level;
            let stored = serde_json::to_value(options).unwrap();
            assert_eq!(stored["crypto_level"], name);
            assert_eq!(stored["allow_insecure_algos"], boolean);
        }
    }

    #[test]
    fn the_api_reads_the_boolean_as_optional_and_lets_the_level_override_it() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};
        let parse = |json| TargetSSHOptions::parse_from_json(Some(json));
        let auth = json!({"kind": "PublicKey"});
        let base = json!({"host": "h", "port": 22, "username": "u", "auth": auth});
        let with = |extra: serde_json::Value| {
            let mut request = base.clone();
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            request
        };

        assert_eq!(
            parse(base.clone()).unwrap().crypto_level,
            SshCryptoLevel::Modern
        );
        assert_eq!(
            parse(with(json!({"crypto_level": "PostQuantumOnly"})))
                .unwrap()
                .crypto_level,
            SshCryptoLevel::PostQuantumOnly
        );

        let legacy = parse(with(json!({"allow_insecure_algos": true}))).unwrap();
        assert_eq!(legacy.crypto_level, SshCryptoLevel::AllowLegacy);
        let response = legacy.to_json().unwrap();
        assert_eq!(response["allow_insecure_algos"], true);
        assert_eq!(response["crypto_level"], "AllowLegacy");

        let post_quantum = parse(with(
            json!({"allow_insecure_algos": false, "crypto_level": "PostQuantumOnly"}),
        ))
        .unwrap();
        assert_eq!(post_quantum.crypto_level, SshCryptoLevel::PostQuantumOnly);
        assert_eq!(
            post_quantum.to_json().unwrap()["allow_insecure_algos"],
            false
        );

        let both = with(json!({"allow_insecure_algos": true, "crypto_level": "Modern"}));
        assert_eq!(parse(both).unwrap().crypto_level, SshCryptoLevel::Modern);
    }

    #[test]
    fn tls_crypto_level_is_optional_in_api_requests() {
        use poem_openapi::types::ParseFromJSON;
        use warpgate_tls::TlsCryptoLevel;

        let parse = |json| Tls::parse_from_json(Some(json)).unwrap().crypto_level;
        assert_eq!(
            parse(json!({"mode": "Required", "verify": true})),
            TlsCryptoLevel::Normal
        );
        assert_eq!(
            parse(json!({"mode": "Required", "verify": true, "crypto_level": "PostQuantumOnly"})),
            TlsCryptoLevel::PostQuantumOnly
        );
    }

    fn default_options(protocol: Protocol) -> TargetOptions {
        let options = |kind: &str, body: serde_json::Value| {
            serde_json::from_value(json!({ kind: body })).unwrap()
        };
        match protocol {
            Protocol::Ssh => options("ssh", json!({"host": "h"})),
            Protocol::Http => options("http", json!({"url": "http://t"})),
            Protocol::Kubernetes => options("kubernetes", json!({"cluster_url": "https://k"})),
            Protocol::MySql => options("mysql", json!({"host": "h"})),
            Protocol::Postgres => options("postgres", json!({"host": "h"})),
            Protocol::Vnc => options("vnc", json!({"host": "h"})),
            Protocol::Rdp => options("rdp", json!({"host": "h"})),
        }
    }

    #[test]
    fn the_target_policy_tightens_exactly_the_protocols_it_can() {
        let everything = PostQuantumPolicy {
            targets: Protocol::all().collect(),
            ..Default::default()
        };
        for protocol in Protocol::all() {
            let stored = default_options(protocol);
            assert_eq!(stored.protocol(), protocol);
            assert_eq!(
                stored.clone().for_connection(&PostQuantumPolicy::default()),
                stored,
                "{protocol}"
            );
            assert_eq!(
                stored.clone().for_connection(&everything) != stored,
                PostQuantumTargetProtocol::of(protocol).is_some(),
                "{protocol}"
            );
        }
    }

    #[test]
    fn post_quantum_only_tls_cannot_be_skipped() {
        let policy = PostQuantumPolicy {
            targets: [Protocol::MySql].into_iter().collect(),
            ..Default::default()
        };
        let TargetOptions::MySql(mysql) = default_options(Protocol::MySql).for_connection(&policy)
        else {
            unreachable!()
        };
        assert_eq!(mysql.tls.crypto_level, TlsCryptoLevel::PostQuantumOnly);
        assert_eq!(mysql.tls.mode, TlsMode::Required);

        let mut own_choice: TargetHTTPOptions =
            serde_json::from_value(json!({"url": "http://t"})).unwrap();
        own_choice.tls.mode = TlsMode::Disabled;
        own_choice.tls.crypto_level = TlsCryptoLevel::PostQuantumOnly;
        let TargetOptions::Http(http) =
            TargetOptions::Http(own_choice).for_connection(&PostQuantumPolicy::default())
        else {
            unreachable!()
        };
        assert_eq!(http.tls.mode, TlsMode::Required);

        let TargetOptions::Ssh(ssh) =
            default_options(Protocol::Ssh).for_connection(&PostQuantumPolicy {
                targets: [Protocol::Ssh].into_iter().collect(),
                ..Default::default()
            })
        else {
            unreachable!()
        };
        assert_eq!(ssh.crypto_level, SshCryptoLevel::PostQuantumOnly);

        let legacy_rdp: TargetOptions = serde_json::from_value(json!({"rdp": {
            "host": "h", "tls_security": "tls_1_0_unsafe", "crypto_level": "post_quantum_only",
        }}))
        .unwrap();
        let TargetOptions::Rdp(rdp) = legacy_rdp.for_connection(&PostQuantumPolicy::default())
        else {
            unreachable!()
        };
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
    }

    /// The two ways of saying "nothing specified" — an absent `tls` block and an
    /// empty one — must both resolve to verifying.
    #[test]
    fn every_target_kind_defaults_to_verifying() {
        use serde_json::from_str;

        let http = |json: &str| from_str::<TargetHTTPOptions>(json).unwrap().tls;
        let mysql = |json: &str| from_str::<TargetMySqlOptions>(json).unwrap().tls;
        let postgres = |json: &str| from_str::<TargetPostgresOptions>(json).unwrap().tls;
        let kubernetes = |json: &str| from_str::<TargetKubernetesOptions>(json).unwrap().tls;

        for tls in [
            http(r#"{"url":"http://t"}"#),
            http(r#"{"url":"http://t","tls":{}}"#),
            mysql("{}"),
            mysql(r#"{"tls":{}}"#),
            postgres("{}"),
            postgres(r#"{"tls":{}}"#),
            kubernetes("{}"),
            kubernetes(r#"{"tls":{}}"#),
        ] {
            assert!(tls.verify);
            assert_eq!(tls, Tls::default());
        }
    }

    /// Turning verification off has to stay possible — it just has to be said.
    #[test]
    fn verification_can_still_be_opted_out_of() {
        let off: TargetHTTPOptions =
            serde_json::from_str(r#"{"url":"http://t","tls":{"verify":false}}"#).unwrap();

        assert!(!off.tls.verify);
    }

    /// Fails when a protocol gains a credential field that `secrets_mut` does not
    /// list: every sentinel string in the serialized options must be a slot.
    #[test]
    fn every_secret_field_is_a_slot() {
        use std::str::FromStr;

        use super::{
            KubernetesTargetAuth, KubernetesTargetCertificateAuth, KubernetesTargetTokenAuth,
            MaybeSecretRef, RdpTargetAuth, RdpTargetPasswordAuth, SSHTargetAuth,
            SshTargetPasswordAuth, TargetOptions, TargetSecrets, VncTargetAuth,
            VncTargetPasswordAuth,
        };

        fn sentinels(value: &serde_json::Value) -> usize {
            match value {
                serde_json::Value::String(s) => usize::from(s == "s"),
                serde_json::Value::Object(map) => map.values().map(sentinels).sum(),
                serde_json::Value::Array(items) => items.iter().map(sentinels).sum(),
                _ => 0,
            }
        }

        let secret = || MaybeSecretRef::from_str("s").unwrap();
        let mut ssh: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        ssh.auth = SSHTargetAuth::Password(SshTargetPasswordAuth { password: secret() });
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth =
            DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password: secret() });
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth =
            DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password: secret() });
        let mut vnc: super::TargetVncOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        vnc.auth = VncTargetAuth::Password(VncTargetPasswordAuth { password: secret() });
        let mut rdp: TargetRdpOptions = serde_json::from_str("{}").unwrap();
        rdp.auth = RdpTargetAuth::Password(RdpTargetPasswordAuth { password: secret() });
        let mut k8s_token: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();
        k8s_token.auth = KubernetesTargetAuth::Token(KubernetesTargetTokenAuth { token: secret() });
        let mut k8s_cert: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();
        k8s_cert.auth = KubernetesTargetAuth::Certificate(KubernetesTargetCertificateAuth {
            certificate: "c".to_string().into(),
            private_key: secret(),
        });

        for mut options in [
            TargetOptions::Ssh(ssh),
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
            TargetOptions::Vnc(vnc),
            TargetOptions::Rdp(rdp),
            TargetOptions::Kubernetes(k8s_token),
            TargetOptions::Kubernetes(k8s_cert),
            TargetOptions::Http(serde_json::from_str(r#"{"url":"http://t"}"#).unwrap()),
        ] {
            let rendered = serde_json::to_value(&options).unwrap();
            assert_eq!(
                options.secrets_mut().len(),
                sentinels(&rendered),
                "{rendered}"
            );
        }
    }

    /// Session snapshots are stored redacted; everything else about the target has
    /// to survive, since the snapshot is what the session list displays.
    #[test]
    fn redaction_blanks_credentials_and_keeps_the_rest() {
        use std::str::FromStr;

        let mut mysql: TargetMySqlOptions =
            serde_json::from_str(r#"{"host":"db","username":"root"}"#).unwrap();
        mysql.auth = db_password_auth(MaybeSecretRef::from_str("hunter2").unwrap());
        let options = TargetOptions::MySql(mysql);

        let snapshot = serde_json::to_value(options.redacted()).unwrap();

        assert_eq!(snapshot["mysql"]["auth"]["password"], "");
        assert_eq!(snapshot["mysql"]["host"], "db");
        assert_eq!(snapshot["mysql"]["username"], "root");
    }

    const MALFORMED: &str = "secret://not a valid ref";

    fn malformed_options() -> TargetOptions {
        let options: TargetOptions = serde_json::from_value(serde_json::json!({
            "mysql": {"host": "db", "auth": {"kind": "password", "password": MALFORMED}}
        }))
        .unwrap();
        assert!(matches!(
            &options,
            TargetOptions::MySql(mysql)
                if mysql.auth == db_password_auth(MaybeSecretRef::Malformed(MALFORMED.into()))
        ));
        options
    }

    /// A stored string that only looks like a reference may be a legacy
    /// plaintext password.
    #[test]
    fn malformed_reference_is_redacted() {
        let snapshot = serde_json::to_value(malformed_options().redacted()).unwrap();

        assert_eq!(snapshot["mysql"]["auth"]["password"], "", "{snapshot}");
        assert_eq!(snapshot["mysql"]["host"], "db");
    }

    /// An HTTP target's upstream credentials live in its headers and in the
    /// URL's userinfo, not in a secret slot.
    #[test]
    fn redaction_blanks_http_headers_and_url_userinfo() {
        let target: Target = serde_json::from_value(serde_json::json!({
            "name": "web", "description": "", "rate_limit_bytes_per_second": null,
            "group_id": null, "ticket_max_duration_seconds": null,
            "ticket_requests_disabled": false, "ticket_require_approval": false,
            "require_approval": false, "ticket_max_uses": null,
            "http": {
                "url": "https://u:p4ss@upstream.example:8443/base?q=1",
                "headers": {"Authorization": "Bearer s3cr3t-upstream"},
            },
        }))
        .unwrap();

        for snapshot in [
            serde_json::to_value(target.redacted()).unwrap(),
            serde_json::to_value(target.options.redacted()).unwrap(),
        ] {
            let http = snapshot.get("http").unwrap();
            assert_eq!(http["url"], "https://upstream.example:8443/base?q=1");
            assert_eq!(http["headers"]["Authorization"], "", "{snapshot}");
        }
    }

    /// An SSH target's `env` is injected into its sessions and can carry
    /// tokens like an HTTP header: its values are blanked, its names kept.
    #[test]
    fn redaction_blanks_ssh_env_values() {
        let options: TargetSSHOptions = serde_json::from_value(serde_json::json!({
            "host": "h",
            "env": {"API_TOKEN": "s3cr3t-env", "REGION": "eu"},
        }))
        .unwrap();
        let stored = serde_json::to_value(TargetOptions::Ssh(options.clone())).unwrap();
        assert_eq!(stored["ssh"]["env"]["API_TOKEN"], "s3cr3t-env");

        let snapshot = serde_json::to_value(TargetOptions::Ssh(options).redacted()).unwrap();
        let ssh = snapshot.get("ssh").unwrap();
        assert_eq!(ssh["env"]["API_TOKEN"], "", "{snapshot}");
        assert_eq!(ssh["env"]["REGION"], "", "{snapshot}");
        assert!(!snapshot.to_string().contains("s3cr3t-env"), "{snapshot}");
    }

    #[test]
    fn url_redaction_only_touches_userinfo() {
        for (url, redacted) in [
            ("http://upstream/a@b?c=@", "http://upstream/a@b?c=@"),
            ("HTTP://Upstream", "HTTP://Upstream"),
            ("http://a:b@c@upstream", "http://upstream/"),
            ("u:p@upstream/x", ""),
            ("", ""),
        ] {
            let mut options: TargetHTTPOptions = serde_json::from_str("{}").unwrap();
            options.url = url.into();
            let TargetOptions::Http(options) = TargetOptions::Http(options).redacted() else {
                unreachable!()
            };
            assert_eq!(options.url, redacted, "{url}");
        }
    }

    #[test]
    fn malformed_reference_is_a_stored_secret() {
        assert_eq!(malformed_options().stored_secrets_mut().len(), 1);
    }
}

#[cfg(test)]
mod signed_statement_tests {
    use super::*;

    /// Off unless set; an older stored row without the field reads as off; it
    /// round-trips and appears in the JSON the admin API returns.
    #[test]
    fn signed_statement_defaults_to_off_and_round_trips() {
        let plain: TargetHTTPOptions =
            serde_json::from_value(serde_json::json!({"url": "http://app.local"})).unwrap();
        assert!(!plain.signed_statement);

        let on: TargetHTTPOptions = serde_json::from_value(
            serde_json::json!({"url": "http://app.local", "signed_statement": true}),
        )
        .unwrap();
        assert!(on.signed_statement);
        let json = serde_json::to_value(&on).unwrap();
        assert_eq!(json["signed_statement"], true);
        let back: TargetHTTPOptions = serde_json::from_value(json).unwrap();
        assert_eq!(back, on);
    }
}

#[cfg(test)]
mod sign_out_return_tests {
    use super::*;

    fn options(path: Option<&str>) -> TargetHTTPOptions {
        serde_json::from_value(serde_json::json!({
            "url": "http://app.local",
            "sign_out_return": path,
        }))
        .unwrap()
    }

    #[test]
    fn sign_out_return_is_off_by_default_and_round_trips() {
        let plain: TargetHTTPOptions =
            serde_json::from_value(serde_json::json!({"url": "http://app.local"})).unwrap();
        assert_eq!(plain.sign_out_return, None);
        assert_eq!(plain.sign_out_return_path(), None);
        assert!(plain.check_sign_out_return().is_ok());
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("sign_out_return").is_none());

        let json = serde_json::to_value(options(Some("/signed-out"))).unwrap();
        assert_eq!(json["sign_out_return"], "/signed-out");
    }

    #[test]
    fn sign_out_return_must_be_a_plain_path() {
        for good in ["/", "/signed-out", "/a/b.html", "/a//b"] {
            let options = options(Some(good));
            assert!(options.check_sign_out_return().is_ok(), "{good}");
            assert_eq!(options.sign_out_return_path(), Some(good));
        }
        for bad in [
            "",
            "signed-out",
            "//elsewhere.example.com",
            "https://elsewhere.example.com/",
            "/\\elsewhere.example.com",
            "/a?b=c",
            "/a#b",
            "/%2e%2e",
            "/a b",
            " /a",
            "/a\t",
            "/a\r\nx: y",
            "/a\u{0}",
            "/a\u{a0}b",
        ] {
            let options = options(Some(bad));
            assert_eq!(
                options.check_sign_out_return(),
                Err(InvalidSignOutReturn),
                "{bad:?}"
            );
            // Already stored, it counts as unset.
            assert_eq!(options.sign_out_return_path(), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod unix_socket_tests {
    use super::*;

    fn options(unix_socket: Option<&str>) -> TargetHTTPOptions {
        let mut json = serde_json::json!({"url": "http://app.local"});
        if let Some(path) = unix_socket {
            json["unix_socket"] = path.into();
        }
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn unix_socket_defaults_to_none_and_round_trips() {
        assert_eq!(options(None).unix_socket, None);
        let serialized = serde_json::to_value(options(None)).unwrap();
        assert!(serialized.get("unix_socket").is_none());

        let with_socket = options(Some("/run/app/app.sock"));
        let round_tripped: TargetHTTPOptions =
            serde_json::from_value(serde_json::to_value(&with_socket).unwrap()).unwrap();
        assert_eq!(round_tripped, with_socket);
        assert_eq!(
            round_tripped.unix_socket.as_deref(),
            Some("/run/app/app.sock")
        );
    }

    #[test]
    fn unix_socket_is_refused_outside_loopback_mode() {
        let with_socket = options(Some("/run/app/app.sock"));
        assert!(with_socket.check_unix_socket(true).is_ok());
        let error = with_socket.check_unix_socket(false).unwrap_err();
        assert!(error.contains("plain_http_on_loopback"), "{error}");
        // Without a socket, nothing to refuse.
        assert!(options(None).check_unix_socket(false).is_ok());
    }

    #[test]
    fn unix_socket_path_must_be_absolute_without_parent_components() {
        for path in ["/run/app/app.sock", "/tmp/a b/x.sock"] {
            assert!(check_unix_socket_path(path).is_ok(), "{path}");
        }
        for path in [
            "",
            "app.sock",
            "./app.sock",
            "run/app.sock",
            "/run/../tmp/app.sock",
            "/",
        ] {
            assert!(check_unix_socket_path(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn unix_socket_path_must_fit_the_platform_socket_address() {
        let longest = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX - 1));
        assert_eq!(longest.len(), UNIX_SOCKET_PATH_MAX);
        assert!(check_unix_socket_path(&longest).is_ok());
        let error = check_unix_socket_path(&format!("{longest}a")).unwrap_err();
        assert!(error.contains("at most"), "{error}");
    }
}
