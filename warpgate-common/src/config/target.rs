use std::collections::HashMap;

use poem_openapi::types::{ParseFromJSON, ParseResult};
use poem_openapi::{Enum, Object, Union};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use warpgate_tls::TlsMode;

use super::defaults::{
    _default_empty_string, _default_empty_vec, _default_mysql_port,
    _default_postgres_idle_timeout_str, _default_postgres_port, _default_rdp_port,
    _default_ssh_ca_mount, _default_ssh_port, _default_username, _default_vnc_port,
};
use crate::secrets::{MaybeSecretRef, SecretRef, StoredSecrets};
use crate::{Protocol, Secret, StoredSecret};

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct KubernetesTargetCertificateAuth {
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetSSHOptions {
    pub host: String,
    #[serde(default = "_default_ssh_port")]
    #[oai(validator(minimum(value = "1")))]
    pub port: u16,
    #[serde(default = "_default_username")]
    pub username: String,
    // It was an `Option<bool>` before 0.29.1, so clients send it as null or
    // not at all, and rows and config files written then may hold a null;
    // both mean false, as they did then. The admin API parses with
    // poem-openapi, everything else with serde, so each gets the rule.
    // Parsing only: the schema still lists the field as required, which is
    // what every response carries (an `#[oai(default)]` would make it
    // optional in responses too).
    #[serde(default, deserialize_with = "deserialize_absent_or_null_as_false")]
    #[oai(deserialize_with = "parse_absent_or_null_as_false")]
    pub allow_insecure_algos: bool,
    #[serde(default)]
    pub auth: SSHTargetAuth,
    #[serde(default)]
    pub jump_host: Option<Uuid>,

    /// Custom environment variables to inject into downstream SSH sessions
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,
}

/// An absent or null boolean parses as false (poem-openapi).
fn parse_absent_or_null_as_false(value: Option<serde_json::Value>) -> ParseResult<bool> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(false),
        value => bool::parse_from_json(value),
    }
}

/// A null boolean deserializes as false (serde; an absent one takes the
/// field's `#[serde(default)]`).
fn deserialize_absent_or_null_as_false<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(false))
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct SshTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct SshTargetPublicKeyAuth {
    /// Specific stored client key to authenticate with; `None` uses the keys
    /// marked default.
    #[serde(default)]
    pub key_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct SshTargetCertificateAuth {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub backend: String,

    /// Mount of the SSH secrets engine
    #[serde(default = "_default_ssh_ca_mount")]
    #[oai(
        default = "_default_ssh_ca_mount",
        validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$")
    )]
    pub mount: String,

    /// Signing role
    #[oai(validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$"))]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetHTTPOptions {
    #[serde(default = "_default_empty_string")]
    pub url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub headers: HashMap<String, String>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// When `true`, the catchall HTTP proxy serves this target without
    /// requiring a Warpgate login. Anonymous and session-authed clients pass
    /// through on a throwaway session that is never stored; admin, user and
    /// cluster tokens hit a public target -> 401 (tokens are not proxy-scoped).
    /// A target that requires admin approval is never bypassed. Default
    /// `false` preserves existing behaviour; serde-default backfills existing
    /// JSON-column rows so no DB migration is required.
    ///
    /// `#[oai(default)]` is NOT a duplicate of `#[serde(default)]`. serde's
    /// governs JSON deserialisation; poem-openapi's `Object` derive is a
    /// separate generator and marks every non-`Option` field REQUIRED in the
    /// emitted schema unless it carries its own default. Without it the admin
    /// API's OpenAPI document would tell clients they must send `public` on
    /// POST /targets and PUT /targets/{id}.
    #[serde(default)]
    #[oai(default)]
    pub public: bool,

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

    /// When `true`, every request Warpgate proxies to this target on a signed-in
    /// session carries a short-lived signed statement of who the session is and
    /// when it last did single sign-on (header `x-warpgate-session-freshness`).
    /// Two cases get none: a target bound to a host (`external_host` set)
    /// outside Warpgate's own host and its subdomains (where the session
    /// cookie is sent), and a ticket session (a ticket is a credential for one
    /// target, not a sign-in).
    /// The keys that verify it are published at `/@warpgate/api/statement-keys`.
    /// Default `false`. `#[oai(default)]` for the same reason as on `public`.
    #[serde(default)]
    #[oai(default)]
    pub signed_statement: bool,

    /// When `true`, one WebSocket at a time is served on this target,
    /// whatever its path: a second signed-in user is refused with 409, and
    /// the same user opening another socket replaces the first.
    /// Refused together with `public`. Default `false`. `#[oai(default)]`
    /// for the same reason as on `public`.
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
}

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

    /// Refuses a `path_allowlist` entry that does not start with `/` or holds
    /// `?`, `#`, `%` or `//`.
    pub fn check_path_allowlist(&self) -> Result<(), String> {
        for (name, list) in [
            ("path_allowlist", &self.path_allowlist),
            ("websocket_paths", &self.websocket_paths),
        ] {
            for entry in list.iter().flatten() {
                if !entry.starts_with('/')
                    || entry.contains(['?', '#', '%'])
                    || entry.contains("//")
                {
                    return Err(format!(
                        "`{name}` entry {entry:?} must start with `/` and hold no `?`, `#`, `%` or `//`"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Refuses `single_websocket` on a public target: a public request
    /// names no user, so no slot could tell a reload from a second viewer.
    pub fn check_single_websocket(&self) -> Result<(), String> {
        if self.single_websocket && self.public {
            return Err("`single_websocket` cannot be combined with `public`".into());
        }
        Ok(())
    }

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

    #[test]
    fn single_websocket_is_refused_on_a_public_target() {
        let options = |public: bool, single_websocket: bool| -> TargetHTTPOptions {
            serde_json::from_value(serde_json::json!({
                "url": "http://app.local",
                "public": public,
                "single_websocket": single_websocket,
            }))
            .unwrap()
        };
        assert!(options(true, true).check_single_websocket().is_err());
        assert!(options(false, true).check_single_websocket().is_ok());
        assert!(options(true, false).check_single_websocket().is_ok());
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

#[cfg(test)]
mod public_flag_tests {
    //! `public: bool` on `TargetHTTPOptions`. Default `false` (private;
    //! existing behaviour) unless explicitly opted in.
    use super::*;

    #[test]
    fn deserializes_public_default_false() {
        let json = r#"{"url": "http://x:80"}"#;
        let opts: TargetHTTPOptions = serde_json::from_str(json).unwrap();
        assert!(!opts.public);
    }

    #[test]
    fn deserializes_public_explicit_true() {
        let json = r#"{"url": "http://x:80", "public": true}"#;
        let opts: TargetHTTPOptions = serde_json::from_str(json).unwrap();
        assert!(opts.public);
    }
}

// `#[serde(default)]` sits on the container, not on each field, so that
// `Default` is the single source for both an absent `tls` block and an absent
// key inside a present one. Spelling the two separately is how `verify` came to
// mean `false` for an omitted block and `true` for an empty one. Kept as a plain
// comment: a doc comment here would surface in the OpenAPI schema.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
#[serde(default)]
pub struct Tls {
    pub mode: TlsMode,
    pub verify: bool,
}

impl Default for Tls {
    fn default() -> Self {
        Self {
            mode: TlsMode::default(),
            // A target that says nothing about certificate checking is not
            // asking for it to be off.
            verify: true,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum DatabaseTargetAuth {
    #[serde(rename = "password")]
    Password(DatabaseTargetPasswordAuth),
    #[serde(rename = "iam_role")]
    IamRole(DatabaseTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct DatabaseTargetPasswordAuth {
    #[serde(default)]
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct DatabaseTargetIamRoleAuth {}

impl Default for DatabaseTargetAuth {
    fn default() -> Self {
        Self::Password(DatabaseTargetPasswordAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetMySqlOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_mysql_port")]
    #[oai(validator(minimum(value = "1")))]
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

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum)]
pub enum PostgresProtocolVersion {
    #[serde(rename = "3.0")]
    #[oai(rename = "3.0")]
    V3_0,
    #[default]
    #[serde(rename = "3.2")]
    #[oai(rename = "3.2")]
    V3_2,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetPostgresOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_postgres_port")]
    #[oai(validator(minimum(value = "1")))]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetVncOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_vnc_port")]
    #[oai(validator(minimum(value = "1")))]
    pub port: u16,

    #[serde(default)]
    pub auth: VncTargetAuth,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum VncTargetAuth {
    #[serde(rename = "none")]
    None(VncTargetNoneAuth),
    #[serde(rename = "password")]
    Password(VncTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct VncTargetNoneAuth {}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct VncTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

impl Default for VncTargetAuth {
    fn default() -> Self {
        Self::None(VncTargetNoneAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Enum, Default)]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetRdpOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_rdp_port")]
    #[oai(validator(minimum(value = "1")))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub domain: Option<String>,

    /// Kerberos KDC for network-level authentication: `tcp://dc:88`, `udp://dc:88`
    /// or a KDC proxy `https://` URL. When set, CredSSP negotiates Kerberos (falling
    /// back to NTLM), which accounts barred from NTLM (Protected Users) require.
    /// The target host must then be a name matching its `TERMSRV/` SPN, not an IP.
    #[serde(default)]
    #[oai(validator(max_length = 2048, pattern = r"^$|^(tcp|udp|https?)://.+"))]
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
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum)]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RdpTargetAuth {
    #[serde(rename = "password")]
    Password(RdpTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct TargetKubernetesOptions {
    #[serde(default = "_default_empty_string")]
    pub cluster_url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub auth: KubernetesTargetAuth,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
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

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct KubernetesTargetTokenAuth {
    pub token: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct KubernetesTargetIamRoleAuth {}

impl Default for KubernetesTargetAuth {
    fn default() -> Self {
        Self::Certificate(KubernetesTargetCertificateAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct Target {
    #[serde(default)]
    pub id: Uuid,
    pub name: String,
    pub description: String,
    #[serde(default = "_default_empty_vec")]
    pub allow_roles: Vec<String>,
    #[serde(flatten)]
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<Uuid>,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    pub ticket_max_uses: Option<i16>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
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
    /// Every external secret reference among the credentials
    pub fn secret_references(&self) -> Vec<SecretRef> {
        self.clone()
            .secrets_mut()
            .into_iter()
            .filter_map(|s| s.as_reference().cloned())
            .collect()
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            TargetOptions::Ssh(_) => Protocol::Ssh,
            TargetOptions::Http(_) => Protocol::Http,
            TargetOptions::Kubernetes(_) => Protocol::Kubernetes,
            TargetOptions::MySql(_) => Protocol::MySql,
            TargetOptions::Postgres(_) => Protocol::Postgres,
            TargetOptions::Vnc(_) => Protocol::Vnc,
            TargetOptions::Rdp(_) => Protocol::Rdp,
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
    fn redact_credentials(&mut self) {
        // redact secrets/tokens that might be passed via headers
        self.headers.values_mut().for_each(String::clear);
        // redact auth from the URL
        self.url = url::Url::parse(&self.url)
            .ok()
            .filter(url::Url::has_host)
            .map(|mut url| {
                // Infallible once the URL has a host
                let _ = url.set_username("");
                let _ = url.set_password(None);
                url.into()
            })
            .unwrap_or_default();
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
            TargetOptions::Ssh(o) => o.secrets_mut(),
            TargetOptions::Http(o) => o.secrets_mut(),
            TargetOptions::Kubernetes(o) => o.secrets_mut(),
            TargetOptions::MySql(o) => o.secrets_mut(),
            TargetOptions::Postgres(o) => o.secrets_mut(),
            TargetOptions::Vnc(o) => o.secrets_mut(),
            TargetOptions::Rdp(o) => o.secrets_mut(),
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
            Self::Http(options) => options.redact_credentials(),
            Self::Ssh(options) => options.redact_credentials(),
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
mod tests {

    use super::{
        DatabaseTargetAuth, DatabaseTargetIamRoleAuth, DatabaseTargetPasswordAuth, MaybeSecretRef,
        PostgresProtocolVersion, RdpTargetCompression, RdpTlsSecurity, SSHTargetAuth, SecretRef,
        SshTargetCertificateAuth, SshTargetIamRoleAuth, SshTargetPasswordAuth,
        SshTargetPublicKeyAuth, Target, TargetHTTPOptions, TargetKubernetesOptions,
        TargetMySqlOptions, TargetOptions, TargetPostgresOptions, TargetRdpOptions,
        TargetSSHOptions, Tls,
    };
    use crate::StoredSecrets;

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

    /// The two ways of saying "nothing specified" — an absent `tls` block and an
    /// empty one — must both resolve to verifying.
    #[test]
    fn omitted_and_empty_tls_agree_on_verifying() {
        let absent: TargetHTTPOptions = serde_json::from_str(r#"{"url":"http://t"}"#).unwrap();
        let empty: TargetHTTPOptions =
            serde_json::from_str(r#"{"url":"http://t","tls":{}}"#).unwrap();

        assert!(absent.tls.verify);
        assert_eq!(absent.tls, empty.tls);
        assert_eq!(absent.tls, Tls::default());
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

        assert!(!ssh.allow_insecure_algos);
        assert!(http.headers.is_empty());
        assert_eq!(postgres.protocol_version, PostgresProtocolVersion::V3_2);
        assert_eq!(rdp.compression, RdpTargetCompression::RemoteFX);
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
        let empty_password = DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth::default());
        assert_eq!(mysql.auth, empty_password);
        assert_eq!(postgres.auth, empty_password);
    }

    /// Registering an SSH target through the admin API: `allow_insecure_algos`
    /// absent or null is accepted and stored as false (it was an
    /// `Option<bool>` before 0.29.1), and true is still stored as true.
    #[test]
    fn ssh_allow_insecure_algos_absent_or_null_registers_as_false() {
        use poem_openapi::types::ParseFromJSON;

        use super::TargetOptions;

        let register = |allow_insecure_algos: Option<serde_json::Value>| {
            let mut body = serde_json::json!({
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
            let TargetOptions::Ssh(ref ssh) = parsed else {
                panic!("not an SSH target: {parsed:?}");
            };
            // What the admin API writes to the options column: the options
            // under their kind.
            let stored = serde_json::to_value(&parsed).unwrap();
            assert_eq!(
                stored["ssh"]["allow_insecure_algos"],
                serde_json::Value::Bool(ssh.allow_insecure_algos),
                "{stored}"
            );
            ssh.allow_insecure_algos
        };

        assert!(!register(None));
        assert!(!register(Some(serde_json::Value::Null)));
        assert!(!register(Some(serde_json::Value::Bool(false))));
        assert!(register(Some(serde_json::Value::Bool(true))));
    }

    /// The same rule through serde, which reads the options column and the
    /// config file: absent or null is false, true stays true.
    #[test]
    fn ssh_allow_insecure_algos_absent_or_null_deserializes_as_false() {
        use super::TargetOptions;

        for (options, expected) in [
            (serde_json::json!({"host": "h"}), false),
            (
                serde_json::json!({"host": "h", "allow_insecure_algos": null}),
                false,
            ),
            (
                serde_json::json!({"host": "h", "allow_insecure_algos": false}),
                false,
            ),
            (
                serde_json::json!({"host": "h", "allow_insecure_algos": true}),
                true,
            ),
        ] {
            let ssh: TargetSSHOptions = serde_json::from_value(options.clone())
                .unwrap_or_else(|error| panic!("{options} refused: {error}"));
            assert_eq!(ssh.allow_insecure_algos, expected, "{options}");

            // A stored row: the options under their kind.
            let row = serde_json::json!({ "ssh": options });
            let stored: TargetOptions = serde_json::from_value(row.clone())
                .unwrap_or_else(|error| panic!("{row} refused: {error}"));
            let TargetOptions::Ssh(ref ssh) = stored else {
                panic!("not an SSH target: {stored:?}");
            };
            assert_eq!(ssh.allow_insecure_algos, expected, "{row}");
        }
    }

    #[test]
    fn every_target_kind_defaults_to_verifying() {
        let mysql: TargetMySqlOptions = serde_json::from_str(r#"{"host":"t"}"#).unwrap();
        let kubernetes: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();

        assert!(mysql.tls.verify);
        assert!(kubernetes.tls.verify);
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
