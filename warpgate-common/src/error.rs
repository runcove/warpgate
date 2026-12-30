use std::error::Error;

use poem::error::ResponseError;
use poem_openapi::ApiResponse;
use uuid::Uuid;
use warpgate_ca::CaError;
use warpgate_ldap::LdapError;
use warpgate_sso::SsoError;
use warpgate_tls::RustlsSetupError;

use crate::{AdminPermission, SecretError};

/// The reason that login protection refused a login
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginRefusal {
    #[error("the address is blocked")]
    IpBlocked,
    #[error("the account is locked")]
    UserLocked,
}

#[derive(thiserror::Error, Debug)]
pub enum WarpgateError {
    #[error("database error: {0}")]
    DatabaseError(#[from] sea_orm::DbErr),
    #[error("ticket not found: {0}")]
    InvalidTicket(Uuid),
    #[error("ticket expired: {0}")]
    TicketExpired(Uuid),
    #[error("invalid target")]
    InvalidTarget,
    #[error("invalid credential type")]
    InvalidCredentialType,
    #[error(transparent)]
    Other(Box<dyn Error + Send + Sync>),
    #[error("user {0} not found")]
    UserNotFound(String),
    #[error("name already exists")]
    NameTaken,
    #[error("role {0} not found")]
    RoleNotFound(String),
    #[error("failed to parse URL: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("deserialization failed: {0}")]
    DeserializeJson(#[from] serde_json::Error),
    #[error("invalid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("no valid Host header found and `external_host` config option is not set")]
    ExternalHostUnknown,
    #[error("current hostname ({0}) is not on the whitelist ({1:?})")]
    ExternalHostNotWhitelisted(String, Vec<String>),
    #[error("URL contains no host")]
    NoHostInUrl,
    #[error("Inconsistent state: {0}")]
    InconsistentState(String),
    /// A request that passed schema validation but is still not acceptable
    #[error("{0}")]
    InvalidRequest(String),
    #[error("request body too large")]
    RequestBodyTooLarge,
    #[error("timed out reading the request body")]
    RequestBodyTimeout,
    /// Somebody called WarpgateServerHandle::set_user_info twice
    #[error("user session is already attributed to another user")]
    UserSessionAlreadyAttributed,
    #[error("user session is no longer open")]
    UserSessionEnded,
    /// A sign-in completed after the user was removed, or from an address
    /// outside the user's current allowed IP ranges
    #[error("sign-in refused: the user may not sign in from this address")]
    UserNoLongerAdmitted,
    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
    #[error(transparent)]
    Sso(#[from] SsoError),
    #[error(transparent)]
    Ca(#[from] CaError),
    #[error(transparent)]
    Ldap(#[from] LdapError),
    #[error(transparent)]
    RusshKeys(#[from] russh::keys::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    RateLimiterInsufficientCapacity(#[from] governor::InsufficientCapacity),
    #[error("Invalid rate limiter quota: {0}")]
    RateLimiterInvalidQuota(u32),
    #[error("Session end")]
    SessionEnd,
    #[error("rcgen: {0}")]
    RcGen(#[from] rcgen::Error),
    #[error("rustls setup: {0}")]
    TlsSetup(#[from] RustlsSetupError),
    #[error("reqwest: {0}")]
    /// Built through `From`, which drops the URL: see there.
    Reqwest(reqwest::Error),
    #[error("admin role required")]
    NoAdminAccess,
    #[error("admin permission required: {0:?}")]
    NoAdminPermission(AdminPermission),
    #[error(
        "you cannot approve your own request: it takes another administrator, or the permission to edit targets"
    )]
    OwnRequestApproval,
    #[error("cannot modify a user with admin permissions you do not hold")]
    TargetUserOutranksAdmin,
    #[error("this user can only manage access roles whose names start with {0:?}")]
    AccessRoleOutsidePrefix(String),
    #[error("this user can only manage target groups whose names start with {0:?}")]
    TargetGroupOutsidePrefix(String),
    #[error("this action is not available to a user limited to access roles with a name prefix")]
    AccessRolePrefixLimited,
    #[error("this user can only change targets it created")]
    TargetNotOwned,
    /// The text names the option and says why it is refused.
    #[error("{0}")]
    LimitedTargetOption(String),
    #[error(
        "an administrator has to change the known host keys of this address: a target that this user did not create, or one with a stored credential, relies on them"
    )]
    LimitedKnownHost,
    #[error("this user can only give an access role with an expiry in the future")]
    LimitedRoleExpiry,
    #[error(
        "this session is also open on targets of another instance; only that instance's targets keep it"
    )]
    SessionSharedWithOtherInstance,
    #[error("this user can only change users it created")]
    UserNotOwned,
    #[error("an API token cannot change its own user's account")]
    TokenOwnAccount,
    #[error("AWS: {0}")]
    Aws(Box<dyn Error + Send + Sync>),
    #[error("IP address {0} is not in the allowed range for user {1}")]
    IpAddrNotAllowed(String, String),
    #[error("login refused: {0}")]
    LoginRefused(LoginRefusal),
    #[error("could not parse IP network address: {0}")]
    InvalidNetworkAddress(String),
    #[error("session limit reached")]
    SessionLimitReached,
    #[error("secret backend: {0}")]
    SecretBackend(#[from] SecretError),
    #[error("an administrator did not approve this session")]
    SessionNotApproved,
    /// A sign-in of any kind on a session authorized by a ticket. A ticket
    /// session never becomes a user session: the person signs out first.
    #[error("sign-in refused on a ticket session: sign out, then sign in with single sign-on")]
    TicketSessionSignIn,
    /// The session's recording could not be started and unrecorded sessions are refused.
    #[error("session refused: its recording could not be started")]
    SessionNotRecorded,
    /// The session's recording failed mid-session and unrecorded sessions are refused.
    #[error("session closed: its recording failed")]
    SessionRecordingFailed,
    #[error("cluster peer unreachable: {0}")]
    ClusterPeerUnreachable(String),
    #[error(transparent)]
    Encryption(#[from] crate::encryption::EncryptionError),
}

/// An alternative to the poem's ResponseError that provides a simplified error reason for the client without sensitive info
pub trait UserFacingReason {
    fn user_facing_reason(&self) -> String;
}

impl<T: UserFacingReason + ?Sized> UserFacingReason for std::sync::Arc<T> {
    fn user_facing_reason(&self) -> String {
        (**self).user_facing_reason()
    }
}

pub fn io_connect_reason(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused => "Target refused the connection",
        std::io::ErrorKind::TimedOut => "Connection to the target timed out",
        _ => "Could not connect to the target",
    }
}

impl UserFacingReason for WarpgateError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::InvalidTicket(_)
            | Self::TicketExpired(_)
            | Self::InvalidTarget
            | Self::InvalidCredentialType
            | Self::UserNotFound(_)
            | Self::NameTaken
            | Self::SessionNotApproved
            | Self::TicketSessionSignIn
            | Self::SessionNotRecorded
            | Self::SessionRecordingFailed
            | Self::UserSessionAlreadyAttributed
            | Self::UserSessionEnded
            | Self::UserNoLongerAdmitted
            | Self::NoAdminAccess
            | Self::NoAdminPermission(_)
            | Self::OwnRequestApproval
            | Self::TargetUserOutranksAdmin
            | Self::AccessRoleOutsidePrefix(_)
            | Self::TargetGroupOutsidePrefix(_)
            | Self::AccessRolePrefixLimited
            | Self::TargetNotOwned
            | Self::LimitedTargetOption(_)
            | Self::LimitedKnownHost
            | Self::LimitedRoleExpiry
            | Self::SessionSharedWithOtherInstance
            | Self::UserNotOwned
            | Self::TokenOwnAccount
            | Self::IpAddrNotAllowed(..)
            | Self::LoginRefused(_)
            | Self::InvalidNetworkAddress(_)
            | Self::SessionLimitReached
            | Self::RateLimiterInvalidQuota(_)
            | Self::ExternalHostUnknown
            | Self::NoHostInUrl
            | Self::InvalidRequest(_)
            | Self::RequestBodyTooLarge
            | Self::RequestBodyTimeout
            | Self::SessionEnd => self.to_string(),

            Self::Sso(e) => e.user_facing_reason(),
            Self::Ldap(e) => e.user_facing_reason(),
            Self::SecretBackend(e) => e.user_facing_reason(),

            // Wraps an error this crate does not control, or names a
            // server-side detail. `ExternalHostNotWhitelisted` and
            // `RoleNotFound` read as caller-authored but interpolate the
            // administrator's configuration: a domain whitelist to an
            // anonymous caller, a configured role name to any SSO user.
            Self::DatabaseError(_) => "database error".into(),
            Self::UrlParse(_) => "failed to parse URL".into(),
            Self::DeserializeJson(_) => "deserialization failed".into(),
            Self::Utf8(_) => "invalid UTF-8".into(),
            Self::InconsistentState(_) => "inconsistent state".into(),
            Self::ExternalHostNotWhitelisted(..) => "hostname is not on the whitelist".into(),
            Self::RoleNotFound(_) => "role not found".into(),
            Self::Io(_) => "I/O error".into(),
            Self::RateLimiterInsufficientCapacity(_) => "rate limiter capacity exceeded".into(),
            Self::RcGen(_) => "certificate generation failed".into(),
            Self::TlsSetup(_) => "TLS setup failed".into(),
            Self::Reqwest(_) => "outbound HTTP request failed".into(),
            Self::ClusterPeerUnreachable(_) => "cluster peer unreachable".into(),
            Self::Aws(_) => "AWS error".into(),
            Self::Ca(_) => "certificate authority error".into(),
            Self::RusshKeys(_) => "SSH key error".into(),
            Self::Encryption(_) => "credential encryption error".into(),
            Self::Other(_) | Self::Anyhow(_) => self
                .status()
                .canonical_reason()
                .unwrap_or("Error")
                .to_owned(),
        }
    }
}

impl UserFacingReason for SsoError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::NotOidc | Self::Mitm | Self::LogoutNotSupported => self.to_string(),
            Self::UrlParse(_)
            | Self::ConfigError(_)
            | Self::Configuration(_)
            | Self::UnsupportedEndpointScheme { .. } => "SSO provider configuration error".into(),
            Self::Discovery(_) => "provider discovery error".into(),
            Self::Verification(_)
            | Self::ClaimsVerification(_)
            | Self::Signing(_)
            | Self::Jwt(_)
            | Self::SignatureVerification(_) => "SSO token verification failed".into(),
            Self::Reqwest(_) | Self::Io(_) | Self::Tls(_) => "SSO provider request failed".into(),
            Self::GoogleDirectory(_) => "Google Directory API error".into(),
            Self::UsernameClaimMissing { .. } => {
                "the SSO account has no username in the claim this provider uses".into()
            }
        }
    }
}

impl UserFacingReason for LdapError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::ConnectionFailed(_) => "LDAP connection failed",
            Self::AuthenticationFailed(_) => "LDAP authentication failed",
            Self::QueryFailed(_) => "LDAP query failed",
            Self::TlsError(_) | Self::RustlSetup(_) => "LDAP TLS error",
            Self::InvalidConfiguration(_) => "LDAP configuration is invalid",
            Self::NoUsername(_) => "cannot determine username for user",
            Self::NoUUID(_) => "cannot determine UUID for user",
            Self::AmbiguousMatch { .. } => "LDAP lookup matched more than one entry",
            Self::LdapClientError(_) | Self::JsonError(_) => "LDAP error",
        }
        .into()
    }
}

impl ResponseError for WarpgateError {
    fn status(&self) -> poem::http::StatusCode {
        match self {
            Self::InvalidTicket(_)
            | Self::TicketExpired(_)
            | Self::UserNotFound(_)
            | Self::RoleNotFound(_)
            | Self::IpAddrNotAllowed(..)
            | Self::UserNoLongerAdmitted
            | Self::LoginRefused(_) => poem::http::StatusCode::UNAUTHORIZED,
            Self::NameTaken | Self::SessionSharedWithOtherInstance => {
                poem::http::StatusCode::CONFLICT
            }
            Self::InvalidRequest(_) => poem::http::StatusCode::BAD_REQUEST,
            Self::RequestBodyTooLarge => poem::http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::RequestBodyTimeout => poem::http::StatusCode::REQUEST_TIMEOUT,
            Self::NoAdminAccess
            | Self::NoAdminPermission(_)
            | Self::OwnRequestApproval
            | Self::TargetUserOutranksAdmin
            | Self::AccessRoleOutsidePrefix(_)
            | Self::TargetGroupOutsidePrefix(_)
            | Self::AccessRolePrefixLimited
            | Self::TargetNotOwned
            | Self::LimitedTargetOption(_)
            | Self::LimitedKnownHost
            | Self::LimitedRoleExpiry
            | Self::UserNotOwned
            | Self::TokenOwnAccount => poem::http::StatusCode::FORBIDDEN,
            Self::SessionLimitReached => poem::http::StatusCode::TOO_MANY_REQUESTS,
            Self::SessionNotApproved | Self::TicketSessionSignIn => {
                poem::http::StatusCode::FORBIDDEN
            }
            Self::SessionNotRecorded | Self::SessionRecordingFailed => {
                poem::http::StatusCode::SERVICE_UNAVAILABLE
            }
            Self::ClusterPeerUnreachable(_) => poem::http::StatusCode::BAD_GATEWAY,
            _ => poem::http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// The URL is dropped: its query can carry a caller's values, and this error
/// reaches the log.
impl From<reqwest::Error> for WarpgateError {
    fn from(err: reqwest::Error) -> Self {
        Self::Reqwest(err.without_url())
    }
}

impl From<Box<dyn Error + Send + Sync + 'static>> for WarpgateError {
    fn from(err: Box<dyn Error + Send + Sync + 'static>) -> Self {
        Self::Other(err)
    }
}

impl ApiResponse for WarpgateError {
    fn meta() -> poem_openapi::registry::MetaResponses {
        poem::error::Error::meta()
    }

    fn register(registry: &mut poem_openapi::registry::Registry) {
        poem::error::Error::register(registry);
    }
}

#[cfg(test)]
mod tests {
    use super::{UserFacingReason, WarpgateError};

    const LEAK: &str = "database error: SELECT secret FROM credentials";

    /// The variant this exists for: `#[error(transparent)]` around an error
    /// this crate does not control, whose `Display` was never written with an
    /// HTTP client as its audience.
    #[test]
    fn a_wrapped_foreign_error_never_reaches_the_client() {
        let leaky = WarpgateError::Other(LEAK.into());
        // Asserted first, or this test would keep passing if the fixture ever
        // stopped carrying the text and would prove nothing about the boundary.
        assert!(leaky.to_string().contains("SELECT"));
        assert_eq!(leaky.user_facing_reason(), "Internal Server Error");
    }

    /// A ticket that expired while the user waited for approval says so,
    /// instead of reading like a missing ticket.
    #[test]
    fn an_expired_ticket_is_reported_as_expired() {
        let expired = WarpgateError::TicketExpired(uuid::Uuid::nil());
        assert!(expired.user_facing_reason().contains("ticket expired"));
    }

    /// A failed outbound request's error is kept without its URL, whose query
    /// can carry a caller's values: neither the error's text nor its debug
    /// form, which both reach the log, contains them.
    #[tokio::test]
    async fn a_reqwest_error_is_kept_without_its_url() {
        const SENTINEL: &str = "q-sentinel-6d1f";
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let client = warpgate_tls::http_client_builder(
            false,
            warpgate_tls::TlsCryptoLevel::Normal,
            warpgate_tls::UnencryptedHttp::Allow,
        )
        .unwrap()
        .build()
        .unwrap();
        let error = client
            .get(format!("http://127.0.0.1:{port}/x?access_token={SENTINEL}"))
            .send()
            .await
            .unwrap_err();
        // The fixture carries the value, or the test would prove nothing.
        assert!(format!("{error:?}").contains(SENTINEL));
        let error = WarpgateError::from(error);
        for logged in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#}"),
        ] {
            assert!(!logged.contains(SENTINEL), "{logged}");
        }
        assert!(matches!(error, WarpgateError::Reqwest(_)));
    }

    /// The other half of the split. Without this the test above would also
    /// pass on a blanket flattening that told every caller nothing at all.
    #[test]
    fn a_message_written_for_the_caller_is_kept() {
        let refusal = WarpgateError::UserNotFound("alice".into());
        assert_eq!(refusal.user_facing_reason(), refusal.to_string());
    }

    /// `ExternalHostNotWhitelisted` reads as caller-authored and is not: its
    /// second field is the admin-configured whitelist, and this fires from the
    /// pre-auth redirect check, so the caller is anonymous.
    #[test]
    fn the_configured_whitelist_is_not_disclosed() {
        let spoofed = WarpgateError::ExternalHostNotWhitelisted(
            "evil.example".into(),
            vec!["internal.corp.example".into()],
        );
        assert!(spoofed.to_string().contains("internal.corp.example"));
        let reason = spoofed.user_facing_reason();
        assert!(!reason.contains("internal.corp.example"), "{reason}");
        assert!(!reason.contains("evil.example"), "{reason}");
    }

    /// A nested error keeps its own kind, and only that.
    #[test]
    fn a_nested_error_passes_its_canonical_reason_through() {
        let sso = WarpgateError::Sso(super::SsoError::Discovery(
            "https://idp.corp.example/.well-known: connection refused".into(),
        ));
        assert_eq!(sso.user_facing_reason(), "provider discovery error");

        let ldap = WarpgateError::Ldap(super::LdapError::AuthenticationFailed(
            "invalid credentials for cn=svc,dc=corp".into(),
        ));
        assert_eq!(ldap.user_facing_reason(), "LDAP authentication failed");
    }
}
