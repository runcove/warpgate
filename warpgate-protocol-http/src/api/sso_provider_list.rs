use std::sync::Arc;
use std::time::Duration;

use poem::Request;
use poem::session::Session;
use poem::web::{Data, Form};
use poem_openapi::param::Query;
use poem_openapi::payload::{Html, Json, Response};
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};
use url::form_urlencoded;
use uuid::Uuid;
use warpgate_admin::api::admin_permission_set;
use warpgate_common::auth::{AuthCredential, AuthStateUserInfo, SsoIdentity, SsoIdentityError};
use warpgate_common::{AdminPermission, LoginRefusal, PostQuantumService, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::ext::{construct_control_plane_url, construct_external_url};
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::{
    AuthenticatedRequestContext, SessionAuthorization, warpgate_csp_with_script_nonce,
};
use warpgate_core::ConfigProvider;
use warpgate_core::auth::step_up::{is_recent_enough, sso_stamp};
use warpgate_core::auth::submit_credential;
use warpgate_sso::{SsoInternalProviderConfig, SsoLoginResponse, SsoMatchBy, SsoProviderConfig};

use crate::SsoLoginState;
use crate::api::auth_scheme::AuthedSession;
use crate::api::common::{
    ProviderSignOut, emit_unknown_authentication_failed_event, logout, provider_sign_out,
};
use crate::common::{
    SessionExt, authorize_session, gateway_pages_origin, get_or_create_auth_state_for_request,
    is_ticket_session, session_cookie_base_host, session_id_for_login,
};
use crate::session::SessionStore;
use crate::sso_request_store::SsoRequestStore;
use crate::step_up::StepUpSessionExt;

pub struct Api;

#[derive(Enum)]
pub enum SsoProviderKind {
    Google,
    Apple,
    Azure,
    Custom,
}

#[derive(Object)]
pub struct SsoProviderDescription {
    pub name: String,
    pub label: String,
    pub kind: SsoProviderKind,
    // None for non-admin users
    pub supports_subject_matching: Option<bool>,
}

#[derive(ApiResponse)]
enum GetSsoProvidersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SsoProviderDescription>>),
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum ReturnToSsoResponse {
    #[oai(status = 307)]
    Ok,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum ReturnToSsoPostResponse {
    #[oai(status = 200)]
    Redirect(Html<String>),
}

#[derive(Deserialize)]
pub struct ReturnToSsoFormData {
    pub code: Option<String>,
    pub state: Option<String>,
}

#[derive(Object)]
struct StartSloResponseParams {
    url: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum StartSloResponse {
    #[oai(status = 200)]
    Ok(Json<StartSloResponseParams>),
    /// The Warpgate session has ended. The provider has no sign-out address,
    /// so its own sign-in goes on.
    #[oai(status = 204)]
    NoSignOutAddress,
    #[oai(status = 400)]
    NotInSsoSession,
    #[oai(status = 404)]
    NotFound,
}

/// `GET /sso/logout`, kept in the API only as a deprecated operation: SSO
/// logout is `POST /sso/logout`, and a GET must never log anyone out (a
/// cross-site link or image would otherwise do it).
#[allow(clippy::large_enum_variant, dead_code)]
#[derive(ApiResponse)]
enum StartSloGetDeprecatedResponse {
    /// Never sent. Declared only so the published schema keeps the success
    /// response this operation had while it was the logout itself.
    #[oai(status = 200)]
    Ok(Json<StartSloResponseParams>),
    #[oai(status = 405)]
    MethodNotAllowed(#[oai(header = "Allow")] String),
}

#[derive(Object)]
pub struct SsoKubernetesConfigDescription {
    pub name: String,
    pub label: String,
    pub issuer_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub client_secret: Option<String>,
}

#[derive(ApiResponse)]
enum GetSsoKubernetesConfigsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SsoKubernetesConfigDescription>>),
    #[oai(status = 403)]
    Forbidden,
}

/// Warpgate's own page with `err` in `login_error`, under `gateway_origin`:
/// empty (site-relative) where the return's host serves that page, the
/// control-plane origin where it is bound to an HTTP target
/// ([`gateway_pages_origin`]).
fn make_redirect_url(gateway_origin: &str, err: &str) -> String {
    error!("SSO error: {err}");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("login_error", err)
        .finish();
    format!("{gateway_origin}/@warpgate?{query}")
}

/// The fixed `login_error` codes an SSO failure reports to a caller that
/// supplied a safe `next=`. They are a stable contract with the caller (see
/// `COVE.md`), so the wire strings are spelled out here and nowhere derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsoLoginError {
    /// Login protection rejected the credential because the client IP is blocked.
    IpBlocked,
    /// Any other SSO validation failure. A locked account lands here too, so an
    /// unproven caller cannot tell a locked account from a wrong one.
    SsoFailed,
    /// SSO succeeded but no Warpgate user matches.
    NoMatchingUser,
    /// The user exists but is not allowed in.
    AccessDenied,
}

impl SsoLoginError {
    const fn code(self) -> &'static str {
        match self {
            Self::IpBlocked => "ip_blocked",
            Self::SsoFailed => "sso_failed",
            Self::NoMatchingUser => "no_matching_user",
            Self::AccessDenied => "access_denied",
        }
    }
}

/// A failed SSO return: the coded reason for a caller that can be sent back to
/// its own `next=`, and the free-text reason for the server log and for the
/// `/@warpgate` page everyone else gets.
struct SsoFailure {
    code: SsoLoginError,
    reason: String,
    /// Seconds until the client IP is unblocked; only set for `IpBlocked`.
    retry_after: Option<u64>,
    /// `(origin, next)` of the SSO start, when it carried a `next`.
    return_to: Option<(String, String)>,
}

impl SsoFailure {
    fn new(code: SsoLoginError, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
            retry_after: None,
            return_to: None,
        }
    }

    fn at(
        return_to: &Option<(String, String)>,
        code: SsoLoginError,
        reason: impl Into<String>,
    ) -> Self {
        let mut failure = Self::new(code, reason);
        failure.return_to = return_to.clone();
        failure
    }

    fn with_retry_after(mut self, retry_after: u64) -> Self {
        self.retry_after = Some(retry_after);
        self
    }

    /// Back to the caller's own `next` with the code when that is a safe
    /// site-relative target, otherwise Warpgate's own page
    /// under `gateway_origin` ([`make_redirect_url`]).
    fn into_redirect_url_at(self, gateway_origin: &str) -> String {
        match self.return_to {
            Some((origin, next)) if is_safe_redirect_target(&next) => {
                error!(code = self.code.code(), "SSO error: {}", self.reason);
                let retry_after = self
                    .retry_after
                    .filter(|_| self.code == SsoLoginError::IpBlocked);
                format!(
                    "{origin}{}",
                    next_with_login_error(&next, self.code, retry_after)
                )
            }
            _ => make_redirect_url(gateway_origin, &self.reason),
        }
    }

    #[cfg(test)]
    fn into_redirect_url(self) -> String {
        self.into_redirect_url_at("")
    }
}

/// Answers an SSO return once its sign-in is decided: the redirect for an
/// admitted one, the failure for one `refused` where it completes.
///
/// The provider's role and group changes are applied either way, so a
/// refusal does not hold them back, and the access they take away ends too.
/// Applying them maps roles and closes sessions; it signs no one in.
async fn finish_sso_return(
    services: &warpgate_core::Services,
    provider_config: &SsoProviderConfig,
    response: &SsoLoginResponse,
    user: &AuthStateUserInfo,
    refused: bool,
    return_to: &Option<(String, String)>,
    admitted_redirect: String,
) -> Result<Result<String, SsoFailure>, WarpgateError> {
    services
        .map_sso_user(provider_config, response, user)
        .await?;
    if refused {
        return Ok(Err(SsoFailure::at(
            return_to,
            SsoLoginError::AccessDenied,
            "Login denied",
        )));
    }
    Ok(Ok(admitted_redirect))
}

/// `next` with `login_error` (and `retry_after`, if given) appended to its
/// query, after dropping any the caller already put there. The query comes
/// before a fragment, which stays last.
fn next_with_login_error(next: &str, code: SsoLoginError, retry_after: Option<u64>) -> String {
    let (before_fragment, fragment) = match next.split_once('#') {
        Some((head, fragment)) => (head, Some(fragment)),
        None => (next, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, query),
        None => (before_fragment, ""),
    };
    let kept = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            // Compared by decoded name: `login%5Ferror` is `login_error` too.
            let (name, _) = form_urlencoded::parse(pair.as_bytes())
                .next()
                .unwrap_or_default();
            name != "login_error" && name != "retry_after"
        })
        .collect::<Vec<_>>()
        .join("&");

    let mut added = form_urlencoded::Serializer::new(String::new());
    added.append_pair("login_error", code.code());
    if let Some(seconds) = retry_after {
        added.append_pair("retry_after", &seconds.to_string());
    }
    let added = added.finish();

    let separator = if kept.is_empty() { "" } else { "&" };
    let mut url = format!("{path}?{kept}{separator}{added}");
    if let Some(fragment) = fragment {
        url.push('#');
        url.push_str(fragment);
    }
    url
}

/// How many times [`is_safe_redirect_target`] percent-decodes a `next`
/// looking for a form that is not site-relative. One that still decodes to
/// something new after this many is refused.
const REDIRECT_TARGET_DECODE_LAYERS: usize = 4;

/// Whether `next` is a site-relative post-login redirect target. This check
/// refuses every absolute URL: one names its own authority, so allowing it
/// would let `?next=` carry the user to another site with a freshly
/// authenticated session. Every `next` Warpgate redirects to passes it,
/// except at the SSO entry, which uses [`is_allowed_next`] and so also takes
/// an absolute URL on the allow-list of [`is_allowed_absolute_next`]. The
/// target-host handoff's begin route uses this check alone.
///
/// `next` is split once, as received, into its path, its query and its
/// fragment (the fragment first, at the first `#`, then the query, at the
/// first `?` before it, as `ticket_query` does), and never split again: an
/// encoded `?` or `#` stays part of its path however often it is decoded.
/// Each part and each layer it percent-decodes to must be safe
/// ([`is_safe_part`]) until decoding changes nothing more, so an encoded
/// `//`, `/\` or scheme cannot become one in a component that decodes it
/// again. The path and the fragment keep every rule; the query alone may
/// carry an encoded `/` (`%2f`), so an OAuth `redirect_uri` fits in it.
pub(crate) fn is_safe_redirect_target(next: &str) -> bool {
    let (before_fragment, fragment) = match next.split_once('#') {
        Some((head, fragment)) => (head, Some(fragment)),
        None => (next, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_fragment, None),
    };
    let mut parts = [
        (RedirectPart::Path, Some(std::borrow::Cow::Borrowed(path))),
        (RedirectPart::Query, query.map(std::borrow::Cow::Borrowed)),
        (
            RedirectPart::Fragment,
            fragment.map(std::borrow::Cow::Borrowed),
        ),
    ];
    for _ in 0..=REDIRECT_TARGET_DECODE_LAYERS {
        let mut changed = false;
        for (kind, part) in &mut parts {
            let Some(layer) = part else { continue };
            if !is_safe_part(*kind, layer) {
                return false;
            }
            let Ok(decoded) = percent_encoding::percent_decode_str(layer).decode_utf8() else {
                return false;
            };
            if decoded != *layer {
                *part = Some(std::borrow::Cow::Owned(decoded.into_owned()));
                changed = true;
            }
        }
        if !changed {
            return true;
        }
    }
    false
}

/// The part of a `next` a layer is checked as ([`is_safe_part`]).
#[derive(Clone, Copy)]
enum RedirectPart {
    Path,
    Query,
    Fragment,
}

/// One layer of one part of a `next` ([`is_safe_redirect_target`]). Every
/// part: no backslash, no encoded `\` (`%5c`, either case), no control
/// character and no `@`. The path and the fragment also have no encoded `/`
/// (`%2f`); only the query may hold one. The path also starts with a single
/// `/` (so no scheme and no authority), and the one `@` it may hold is the
/// leading one of Warpgate's own `/@warpgate` pages. The fragment stays as
/// strict as the path because the web app routes on it (`#/...`). Browsers
/// read both `//host` and `/\host` as protocol-relative authorities, so a
/// leading slash alone doesn't make a path site-relative; an `@` is where an
/// authority's user part ends.
fn is_safe_part(kind: RedirectPart, layer: &str) -> bool {
    if layer.contains('\\') || layer.chars().any(char::is_control) {
        return false;
    }
    let lower = layer.to_ascii_lowercase();
    if lower.contains("%5c") {
        return false;
    }
    if !matches!(kind, RedirectPart::Query) && lower.contains("%2f") {
        return false;
    }
    let at_checked = match kind {
        RedirectPart::Path => {
            let Some(rest) = layer.strip_prefix('/') else {
                return false;
            };
            if rest.starts_with('/') {
                return false;
            }
            rest.strip_prefix("@warpgate")
                .filter(|after| after.is_empty() || after.starts_with(['/', '?', '#']))
                .unwrap_or(rest)
        }
        RedirectPart::Query | RedirectPart::Fragment => layer,
    };
    !at_checked.contains('@')
}

/// The hosts an absolute `next` may name, each with the port Warpgate is
/// reached on there. Built from the config, never from the request, so a
/// forged `Host` header cannot widen it.
#[derive(Debug, Clone, Default)]
pub(crate) struct NextOrigins {
    /// The control-plane host (`http.external_host`, else `external_host`). A
    /// port written in `http.external_host` wins, as in its own URL.
    control: Option<(String, u16)>,
    /// The session cookie's domain (`external_host`): it and its subdomains.
    cookie: Option<(String, u16)>,
}

impl NextOrigins {
    pub(crate) async fn from_config(config: &warpgate_common::WarpgateConfig) -> Self {
        fn host_port(url: &url::Url) -> Option<(String, u16)> {
            Some((url.host_str()?.to_owned(), url.port_or_known_default()?))
        }
        Self {
            control: construct_control_plane_url(config)
                .await
                .ok()
                .and_then(|url| host_port(&url)),
            cookie: match (
                session_cookie_base_host(config).await,
                construct_external_url(None, config, None).await.ok(),
            ) {
                (Some(host), Some(url)) => url.port_or_known_default().map(|port| (host, port)),
                _ => None,
            },
        }
    }
}

/// A post-login `next` the caller may carry: a site-relative path
/// ([`is_safe_redirect_target`]) or an allowed absolute URL
/// ([`is_allowed_absolute_next`]).
pub(crate) fn is_allowed_next(next: &str, origins: &NextOrigins) -> bool {
    is_safe_redirect_target(next) || is_allowed_absolute_next(next, origins)
}

/// Whether `next` is an absolute URL the browser may be sent to after
/// sign-in, because a host under the cookie domain is one the browser may be
/// sent to (the session cookie itself is host-only). Stricter than the web
/// UI's `sanitizeRedirect`. All of these hold:
/// - the raw text has no control character, whitespace or backslash, and
///   starts with `https://` (any case) and no third slash;
/// - it parses, with scheme `https`, no userinfo, and a domain host (never an
///   IP literal) with no trailing dot;
/// - the host (no empty label, so no trailing dot) is the control-plane host,
///   or the cookie domain, or a whole-label subdomain of it
///   (`a.example.com` for `example.com`, never `evilexample.com`);
/// - the port (`443` when none is written) is the one written in
///   `http.external_host` for the control-plane host, and that port only, even
///   where the host is under the cookie domain; everywhere else, and when none
///   is written there, the configured external port, else the listen port.
///
/// The parser lower-cases the host and turns IDNA into punycode, so hosts are
/// compared as ASCII.
fn is_allowed_absolute_next(next: &str, origins: &NextOrigins) -> bool {
    const PREFIX: &str = "https://";
    if next
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return false;
    }
    let Some(head) = next.get(..PREFIX.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(PREFIX)
        || next.get(PREFIX.len()..).is_none_or(|r| r.starts_with('/'))
    {
        return false;
    }
    let Ok(url) = url::Url::parse(next) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return false;
    };
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    if host.split('.').any(str::is_empty) {
        return false;
    }
    if let Some((own, own_port)) = &origins.control
        && host == own
    {
        return port == *own_port;
    }
    origins.cookie.as_ref().is_some_and(|(base, base_port)| {
        port == *base_port
            && (host == base
                || host
                    .strip_suffix(base.as_str())
                    .is_some_and(|label| label.len() > 1 && label.ends_with('.')))
    })
}

/// Resolves the post-login redirect. A relative `next` is resolved against the
/// origin the identity provider returned the browser to; both halves are
/// checked before they meet here — the path by [`is_safe_redirect_target`],
/// the origin by `construct_external_url`'s domain whitelist — so neither a
/// crafted `next` nor a forged `Host` header can send the user off-site. An
/// absolute `next` that [`is_allowed_absolute_next`] still allows goes as the
/// parser's canonical form (lower-case host, punycode).
fn post_login_redirect(next: Option<&str>, return_origin: &str, origins: &NextOrigins) -> String {
    match next {
        Some(next) if is_safe_redirect_target(next) => format!("{return_origin}{next}"),
        Some(next) if is_allowed_absolute_next(next, origins) => url::Url::parse(next).map_or_else(
            |_| format!("{return_origin}/@warpgate#/login"),
            String::from,
        ),
        _ => format!("{return_origin}/@warpgate#/login"),
    }
}

/// Whole seconds from now to `expires_at`; zero once it has passed.
fn seconds_until(expires_at: OffsetDateTime) -> u64 {
    u64::try_from((expires_at - OffsetDateTime::now_utc()).whole_seconds()).unwrap_or(0)
}

/// The failure for a login that login protection refused, whether at the
/// session's auth state or at the credential. A refused address reports
/// `ip_blocked` with the seconds until it is unblocked; a locked account
/// reports `sso_failed`, so a caller that has not proved itself cannot tell a
/// locked account from a wrong one.
async fn refusal_failure(
    services: &warpgate_core::Services,
    client_ip: Option<std::net::IpAddr>,
    refusal: LoginRefusal,
    return_to: &Option<(String, String)>,
) -> SsoFailure {
    let blocked_until = match (refusal, client_ip) {
        (LoginRefusal::IpBlocked, Some(ip)) => services
            .login_protection
            .check_ip_blocked(&ip)
            .await
            .inspect_err(|e| {
                warn!("Failed to read the IP block after a refused SSO return: {e:?}");
            })
            .ok()
            // The address was refused as blocked a moment ago, so no block now
            // means it has just ended: no seconds left, not an unknown time.
            .map(|block| block.map_or_else(OffsetDateTime::now_utc, |block| block.expires_at)),
        _ => None,
    };
    failure_for_refusal(refusal, blocked_until, return_to)
}

/// [`refusal_failure`] once the block's expiry, if any, is known.
fn failure_for_refusal(
    refusal: LoginRefusal,
    blocked_until: Option<OffsetDateTime>,
    return_to: &Option<(String, String)>,
) -> SsoFailure {
    let reason = format!("Login denied: {refusal}");
    match refusal {
        LoginRefusal::IpBlocked => {
            let failure = SsoFailure::at(return_to, SsoLoginError::IpBlocked, reason);
            match blocked_until {
                Some(expires_at) => failure.with_retry_after(seconds_until(expires_at)),
                None => failure,
            }
        }
        LoginRefusal::UserLocked => SsoFailure::at(return_to, SsoLoginError::SsoFailed, reason),
    }
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/sso/providers",
        method = "get",
        operation_id = "get_sso_providers"
    )]
    async fn api_get_all_sso_providers(
        &self,
        ctx: Data<&UnauthenticatedRequestContext>,
        auth_ctx: Option<Data<&AuthenticatedRequestContext>>,
    ) -> Result<GetSsoProvidersResponse, WarpgateError> {
        let can_edit_users = match auth_ctx {
            Some(auth_ctx) => admin_permission_set(&auth_ctx)
                .await?
                .contains(AdminPermission::UsersEdit),
            None => false,
        };
        let mut providers = ctx
            .services()
            .config
            .lock()
            .await
            .store
            .sso_providers
            .clone();
        providers.sort_by(|a, b| a.label().cmp(b.label()));
        Ok(GetSsoProvidersResponse::Ok(Json(
            providers
                .into_iter()
                .map(|p| SsoProviderDescription {
                    name: p.name.clone(),
                    label: p.label().to_string(),
                    kind: match p.provider {
                        SsoInternalProviderConfig::Google { .. } => SsoProviderKind::Google,
                        SsoInternalProviderConfig::Apple { .. } => SsoProviderKind::Apple,
                        SsoInternalProviderConfig::Azure { .. } => SsoProviderKind::Azure,
                        SsoInternalProviderConfig::Custom { .. } => SsoProviderKind::Custom,
                    },
                    supports_subject_matching: can_edit_users
                        .then_some(p.match_by == SsoMatchBy::Subject),
                })
                .collect(),
        )))
    }

    #[oai(path = "/sso/return", method = "get", operation_id = "return_to_sso")]
    async fn api_return_to_sso_get(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        sso_store: Data<&SsoRequestStore>,
        code: Query<Option<String>>,
        state: Query<Option<String>>,
    ) -> Result<Response<ReturnToSsoResponse>, WarpgateError> {
        let url = match self
            .api_return_to_sso_get_common(
                req,
                session,
                ctx,
                sso_store,
                code.as_ref(),
                state.as_ref(),
            )
            .await?
        {
            Ok(url) => url,
            Err(failure) => failure.into_redirect_url_at(&gateway_pages_origin(req).await),
        };

        Ok(Response::new(ReturnToSsoResponse::Ok).header("Location", url))
    }

    #[oai(
        path = "/sso/return",
        method = "post",
        operation_id = "return_to_sso_with_form_data"
    )]
    async fn api_return_to_sso_post(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        sso_store: Data<&SsoRequestStore>,
        data: Form<ReturnToSsoFormData>,
        state: Query<Option<String>>,
    ) -> Result<Response<ReturnToSsoPostResponse>, WarpgateError> {
        let url = match self
            .api_return_to_sso_get_common(
                req,
                session,
                ctx,
                sso_store,
                data.code.as_ref(),
                data.state.as_ref().or(state.as_ref()),
            )
            .await?
        {
            Ok(url) => url,
            Err(failure) => failure.into_redirect_url_at(&gateway_pages_origin(req).await),
        };

        let csp_nonce = Uuid::new_v4().simple().to_string();
        let serialized_url = html_escape::encode_script(&serde_json::to_string(&url)?).to_string();
        let attr_url = html_escape::encode_double_quoted_attribute(&url);
        let text_url = html_escape::encode_text(&url);
        Ok(Response::new(ReturnToSsoPostResponse::Redirect(
            poem_openapi::payload::Html(format!(
                "<!doctype html>\n
                <html>
                    <meta name=\"color-scheme\" content=\"light dark\">
                    <script nonce=\"{csp_nonce}\">location.href = {serialized_url};</script>
                    <body>
                        Redirecting to <a href=\"{attr_url}\">{text_url}</a>...
                    </body>
                </html>
            "
            )),
        ))
        .header(
            "content-security-policy",
            warpgate_csp_with_script_nonce(&csp_nonce),
        ))
    }

    async fn api_return_to_sso_get_common(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        sso_store: Data<&SsoRequestStore>,
        code: Option<&String>,
        state: Option<&String>,
    ) -> Result<Result<String, SsoFailure>, WarpgateError> {
        // First: a ticket session never becomes a user session. Refused with
        // 403 before the handshake is taken or anything is written, so the
        // session stays exactly as it was. `authorize_session` refuses it too.
        if is_ticket_session(session) {
            warn!("SSO return refused: the browser session is authorized by a ticket");
            return Err(WarpgateError::TicketSessionSignIn);
        }

        // pull services locally for convenience
        let services = ctx.services();
        let client_ip = get_client_ip_addr(req, services).await;

        let Some(code) = code else {
            return Ok(Err(SsoFailure::new(
                SsoLoginError::SsoFailed,
                "No authorization code in the return URL request",
            )));
        };

        let Some(state) = state else {
            return Ok(Err(SsoFailure::new(
                SsoLoginError::SsoFailed,
                "No SSO state parameter in the return request",
            )));
        };

        // The handshake is looked up by the `state` the IdP echoed, and only
        // for the session that started it (see `crate::sso_request_store`), so
        // a valid `state` presented from another session finds nothing.
        let session_id = session_id_for_login(req, &ctx).await?;
        let Some(context) = sso_store.take(state, &session_id).await else {
            return Ok(Err(SsoFailure::new(
                SsoLoginError::SsoFailed,
                "Not in an active SSO process",
            )));
        };

        // Where a failure sends the caller back to. Taken now because
        // `verify_code` consumes the request half of the context.
        let return_to = context
            .next_url
            .clone()
            .map(|next| (context.return_origin.clone(), next));

        // Defence in depth: the store is already keyed by `state`.
        if !context.request.verify_state(state) {
            return Ok(Err(SsoFailure::at(
                &return_to,
                SsoLoginError::SsoFailed,
                "Invalid SSO state parameter",
            )));
        }

        // Read now: `verify_code` consumes the request half of the context.
        let started_at = context.request.started_at();
        let forced = context.request.forced();

        let response = match context
            .request
            .verify_code(
                (*code).clone(),
                services
                    .service_crypto_level(PostQuantumService::Sso)
                    .await?,
            )
            .await
        {
            Ok(response) => response,
            Err(e) => {
                warn!("Failed to verify SSO code: {e:?}");
                // Without a safe `next` to go back to this stays the error it
                // always was.
                if !return_to
                    .as_ref()
                    .is_some_and(|(_, next)| is_safe_redirect_target(next))
                {
                    return Err(e.into());
                }
                return Ok(Err(SsoFailure::at(
                    &return_to,
                    SsoLoginError::SsoFailed,
                    "Failed to verify the SSO authorization code",
                )));
            }
        };

        let sso = VerifiedSso {
            provider: context.provider,
            supports_single_logout: context.supports_single_logout,
            next_url: context.next_url,
            return_origin: context.return_origin,
            started_at,
            forced,
        };
        complete_sso_return(req, session, &ctx, client_ip, &sso, response, &return_to).await
    }

    #[oai(
        path = "/sso/logout",
        method = "post",
        operation_id = "initiate_sso_logout"
    )]
    async fn api_start_slo(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        session_middleware: Data<&Arc<Mutex<SessionStore>>>,
    ) -> Result<StartSloResponse, WarpgateError> {
        let Some(login) = session.get_sso_login_state() else {
            warn!("SSO logout requested for a session that did not log in via SSO");
            return Ok(StartSloResponse::NotInSsoSession);
        };

        // Log out of Warpgate first. The IdP's single logout below is
        // best-effort on top of it: a provider no longer configured, an IdP
        // that cannot be reached or one without single logout must not leave
        // the Warpgate login live.
        logout(session, session_middleware.0, ctx.services()).await;

        let return_url =
            construct_external_url(Some(req), &*ctx.services().config.lock().await, None).await?;
        debug!("Return URL: {}", &return_url);

        let provider = login.provider;
        Ok(
            match provider_sign_out(ctx.services(), &provider, Some(&login.token), return_url)
                .await?
            {
                ProviderSignOut::Address(url) => {
                    StartSloResponse::Ok(Json(StartSloResponseParams { url }))
                }
                ProviderSignOut::NoAddress => StartSloResponse::NoSignOutAddress,
                ProviderSignOut::UnknownProvider => {
                    warn!(%provider, "SSO logout requested for a provider that is no longer configured");
                    StartSloResponse::NotFound
                }
            },
        )
    }

    /// Deprecated: use `POST /sso/logout`. Logs nobody out and reads or
    /// writes no session state; it only answers 405 with `Allow: POST`.
    #[oai(
        path = "/sso/logout",
        method = "get",
        operation_id = "initiate_sso_logout_get_deprecated",
        deprecated = true
    )]
    async fn api_start_slo_get_deprecated(&self) -> StartSloGetDeprecatedResponse {
        StartSloGetDeprecatedResponse::MethodNotAllowed("POST".to_string())
    }

    #[oai(
        path = "/sso/kubernetes-configs",
        method = "get",
        operation_id = "get_sso_kubernetes_configs"
    )]
    async fn api_get_sso_kubernetes_configs(
        &self,
        ctx: AuthedSession,
    ) -> Result<GetSsoKubernetesConfigsResponse, WarpgateError> {
        if ctx.auth.as_full_user().is_none() {
            return Ok(GetSsoKubernetesConfigsResponse::Forbidden);
        }
        let mut providers = ctx
            .services()
            .config
            .lock()
            .await
            .store
            .sso_providers
            .clone();
        providers.sort_by(|a, b| a.label().cmp(b.label()));
        let configs = providers
            .iter()
            .filter_map(|p| {
                let k = p.kubernetes.as_ref()?;
                let issuer_url = p.provider.issuer_url().ok()?;
                Some(SsoKubernetesConfigDescription {
                    name: p.name.clone(),
                    label: p.label().to_string(),
                    issuer_url: issuer_url.to_string(),
                    client_id: k.client_id.clone(),
                    scopes: k.scopes_or_default(),
                    client_secret: k.client_secret.clone(),
                })
            })
            .collect();
        Ok(GetSsoKubernetesConfigsResponse::Ok(Json(configs)))
    }
}

/// Why the SSO return was refused: the session would be left without a
/// recent stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StampRefused {
    /// Forced, and the provider reported no `auth_time`.
    NoSignInTime,
    /// Forced, and the `auth_time` yields no new stamp: older than the
    /// round's start beyond the tolerance, ahead of our clock beyond the
    /// skew, or not newer than the previous stamp.
    NotSignedInAgain,
    /// Step-up is on and the stamp the session would hold is not recent
    /// enough.
    StepUpStale,
}

impl StampRefused {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NoSignInTime => "no_sign_in_time",
            Self::NotSignedInAgain => "not_signed_in_again",
            Self::StepUpStale => "step_up_stale",
        }
    }

    /// A refused forced return ends on Warpgate's own page with a text that
    /// names the cause, never on the caller's `next`, whatever kind `next`
    /// is. A stale step-up return goes back to `next` as it always did.
    fn into_failure(self, return_to: &Option<(String, String)>) -> SsoFailure {
        match self {
            Self::NoSignInTime => SsoFailure::new(
                SsoLoginError::SsoFailed,
                "Forced sign-in refused: the SSO provider sent no sign-in time",
            ),
            Self::NotSignedInAgain => SsoFailure::new(
                SsoLoginError::SsoFailed,
                "Forced sign-in refused: the SSO provider did not sign you in again",
            ),
            Self::StepUpStale => SsoFailure::at(
                return_to,
                SsoLoginError::SsoFailed,
                "The SSO provider did not report a recent authentication",
            ),
        }
    }
}

/// The handshake a verified SSO response answers.
struct VerifiedSso {
    provider: String,
    supports_single_logout: bool,
    next_url: Option<String>,
    return_origin: String,
    /// When the handshake started, unix seconds.
    started_at: i64,
    /// Whether it demanded a fresh login.
    forced: bool,
}

/// The SSO return from the provider's verified `response` on: finds the
/// user, submits the credential, signs the browser session in and stamps it.
async fn complete_sso_return(
    req: &Request,
    session: &Session,
    ctx: &UnauthenticatedRequestContext,
    client_ip: Option<std::net::IpAddr>,
    sso: &VerifiedSso,
    response: SsoLoginResponse,
    return_to: &Option<(String, String)>,
) -> Result<Result<String, SsoFailure>, WarpgateError> {
    let services = ctx.services();
    let providers_config = ctx
        .services()
        .config
        .lock()
        .await
        .store
        .sso_providers
        .clone();
    let mut iter = providers_config.iter();
    let Some(provider_config) = iter.find(|x| x.name == sso.provider) else {
        return Ok(Err(SsoFailure::at(
            return_to,
            SsoLoginError::SsoFailed,
            format!("No provider matching {}", sso.provider),
        )));
    };

    let identity = match SsoIdentity::from_sso_response(provider_config.match_by, &response) {
        Ok(identity) => identity,
        Err(SsoIdentityError::EmailNotVerified) => {
            error!(
                "SSO login attempt with an unverified email: {:?}",
                response.email
            );
            error!(
                "The SSO provider did provide an email_verified claim, and it is false. Since the provider provides this claim, Warpgate requires the email to be verified."
            );
            return Ok(Err(SsoFailure::at(
                return_to,
                SsoLoginError::SsoFailed,
                "The SSO account's e-mail is not verified",
            )));
        }
        Err(SsoIdentityError::NoEmail) => {
            return Ok(Err(SsoFailure::at(
                return_to,
                SsoLoginError::SsoFailed,
                "No e-mail information in the SSO response",
            )));
        }
    };
    let login = identity.matched_value().to_owned();
    info!("SSO login as {login}");
    let cred = AuthCredential::Sso {
        provider: provider_config.name.clone(),
        identity,
    };

    let user = services
        .config_provider
        .user_for_sso_credential(
            &cred,
            response.preferred_username.clone(),
            provider_config.clone(),
        )
        .await?;
    let Some(user) = user else {
        let session_id = session_id_for_login(req, ctx).await?;
        emit_unknown_authentication_failed_event(
            session_id,
            client_ip,
            &login,
            &cred.readable_description(),
            "unknown user",
        );
        return Ok(Err(SsoFailure::at(
            return_to,
            SsoLoginError::NoMatchingUser,
            format!("No user matching {login}"),
        )));
    };

    // The stamp this return leaves on the session, decided before the
    // credential is submitted so a refused return leaves nothing accepted
    // in the auth state.
    let step_up_interval = ctx
        .services()
        .config
        .lock()
        .await
        .store
        .step_up_interval
        .as_ref()
        .and_then(|s| s.http);
    let resulting_stamp = match resulting_sso_stamp(
        session,
        &user,
        &response,
        sso.started_at,
        sso.forced,
        OffsetDateTime::now_utc(),
        step_up_interval,
    ) {
        Ok(stamp) => stamp,
        Err(refused) => return Ok(Err(refused.into_failure(return_to))),
    };

    let state_arc = match get_or_create_auth_state_for_request(req, &user.username, ctx, None).await
    {
        Ok(state) => state,
        Err(e) => {
            if matches!(e, WarpgateError::IpAddrNotAllowed(..)) {
                let session_id = session_id_for_login(req, ctx).await?;
                emit_unknown_authentication_failed_event(
                    session_id,
                    client_ip,
                    &user.username,
                    &cred.readable_description(),
                    "IP address not allowed",
                );
                return Ok(Err(SsoFailure::at(
                    return_to,
                    SsoLoginError::AccessDenied,
                    "Login denied: your IP address is not in the allowed range for this user",
                )));
            }
            if let WarpgateError::LoginRefused(refusal) = e {
                return Ok(Err(refusal_failure(
                    services, client_ip, refusal, return_to,
                )
                .await));
            }
            return Err(e);
        }
    };

    let mut state = state_arc.lock().await;
    // The state looked the account up by name; it must be the one the
    // provider's sign-in resolved to.
    if state.user_info().id != user.id {
        warn!(username = %user.username, "SSO user changed while signing in");
        return Ok(Err(SsoFailure::at(
            return_to,
            SsoLoginError::NoMatchingUser,
            format!("No user matching {login}"),
        )));
    }
    // The address the credential gate checks and the failure is recorded
    // against: the auth state's own, which the rest of the login code uses.
    let state_ip = state.remote_ip();

    let outcome = match submit_credential(
        &mut state,
        cred,
        ctx.services().config_provider.as_ref(),
        &ctx.services().login_protection,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(WarpgateError::LoginRefused(refusal)) => {
            return Ok(Err(
                refusal_failure(services, state_ip, refusal, return_to).await
            ));
        }
        Err(error) => return Err(error),
    };

    if !outcome.is_valid() {
        return Ok(Err(SsoFailure::at(
            return_to,
            SsoLoginError::SsoFailed,
            format!("Failed to validate SSO credential for {}", user.username),
        )));
    }

    // Stored before any remaining factor so back-channel logout and SLO
    // can find the session even when TOTP or an approval is still pending.
    let login_state = || SsoLoginState {
        provider: sso.provider.clone(),
        token: response.id_token.clone(),
        supports_single_logout: sso.supports_single_logout,
        subject: Some(response.subject.clone()),
        sid: response.sid.clone(),
    };
    session.set_sso_login_state(login_state());

    // Set when the sign-in is refused where it completes: the user was
    // removed or renamed, or their allowed ranges changed to leave this address out,
    // while it was in progress.
    let mut refused = false;
    if let Ok(user_info) = outcome.into_accepted() {
        match authorize_session(req, ctx, user_info).await {
            Ok(()) => {
                // `authorize_session` can clear the session, so store it
                // again.
                session.set_sso_login_state(login_state());
                // Stamp the HTTP per-session step-up clock, after
                // `authorize_session` (which can clear the session). Only
                // the SSO return path stamps: password / OTP logins are not
                // SSO handshakes and must not refresh the clock, else a
                // user who only ever logs in via password would never
                // re-SSO and the step-up gate would silently become a
                // no-op.
                match resulting_stamp.and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok()) {
                    Some(at) => crate::step_up::stamp_sso(session, &services.db, at).await?,
                    None => session.clear_last_sso_at(),
                }
                state.emit_authenticated_event_once();
                if let Some(login) = state.sso_login() {
                    services.record_accepted_sso_login(user.id, login).await;
                }
                if let Some(ip) = client_ip {
                    let _ = services
                        .login_protection
                        .clear_failed_attempts(&ip, &user.username)
                        .await;
                }
            }
            Err(WarpgateError::UserNoLongerAdmitted) => refused = true,
            Err(error) => return Err(error),
        }
    }
    drop(state);

    let next_origins = NextOrigins::from_config(&*services.config.lock().await).await;
    finish_sso_return(
        services,
        provider_config,
        &response,
        &user,
        refused,
        return_to,
        post_login_redirect(sso.next_url.as_deref(), &sso.return_origin, &next_origins),
    )
    .await
}

/// The stamp the session holds after an SSO return by `user`, in unix
/// seconds, or the [`StampRefused`] cause.
///
/// It comes from the ID token's `auth_time` (bound to this handshake's state
/// and nonce), never from our clock: see `sso_stamp`. The previous stamp counts
/// only when the session already belongs to the same user, since a different
/// user's sign-in replaces the session and starts it with no stamp.
///
/// A forced return (the handshake demanded a fresh login) whose `auth_time`
/// yields no new stamp is always refused ([`StampRefused::NoSignInTime`] or
/// [`StampRefused::NotSignedInAgain`]), with or without step-up: the
/// provider did not show the user logging in again, and the session keeps no
/// older stamp to stand in for it.
///
/// With HTTP step-up on, a return that would leave the session without a
/// stamp that [`is_recent_enough`] is refused, so a provider that ignores the
/// re-authentication request (or reports no `auth_time`) cannot buy a session
/// that step-up would only bounce straight back to SSO. `None` means the
/// session ends up with no stamp, and the caller clears it.
fn resulting_sso_stamp(
    session: &Session,
    user: &AuthStateUserInfo,
    response: &SsoLoginResponse,
    started_at: i64,
    forced: bool,
    now: OffsetDateTime,
    step_up_interval: Option<Duration>,
) -> Result<Option<i64>, StampRefused> {
    let previous = match session.get_auth() {
        Some(SessionAuthorization::User { user_id, .. }) if user_id == user.id => session
            .get_last_sso_at()
            .map(OffsetDateTime::unix_timestamp),
        _ => None,
    };
    let new_stamp = sso_stamp(
        response.auth_time,
        started_at,
        forced,
        now.unix_timestamp(),
        previous,
    );
    if forced && new_stamp.is_none() {
        let cause = if response.auth_time.is_some() {
            StampRefused::NotSignedInAgain
        } else {
            StampRefused::NoSignInTime
        };
        warn!(
            username = %user.username,
            has_auth_time = response.auth_time.is_some(),
            cause = cause.as_str(),
            "SSO login refused: a forced sign-in carried no usable fresh auth_time"
        );
        return Err(cause);
    }
    let resulting = new_stamp.or(previous);
    if let Some(interval) = step_up_interval {
        let recent = resulting.and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok());
        if !is_recent_enough(recent, interval, now) {
            warn!(
                username = %user.username,
                forced,
                has_auth_time = response.auth_time.is_some(),
                cause = StampRefused::StepUpStale.as_str(),
                "SSO login refused: the provider did not report a recent enough authentication"
            );
            return Err(StampRefused::StepUpStale);
        }
    }
    Ok(resulting)
}

#[cfg(test)]
mod tests {
    use sea_orm::{ActiveModelTrait, ColumnTrait, IntoActiveModel, QueryFilter, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_common::{LoginRefusal, Protocol, RoleId, UserId, WarpgateError};
    use warpgate_core::auth::step_up::FORCED_SSO_SKEW_SECS;
    use warpgate_db_entities::{Parameters, Role, SsoCredential, UserRoleAssignment};
    use warpgate_sso::{SsoLoginResponse, SsoProviderConfig};

    use super::{
        NextOrigins, SsoFailure, SsoLoginError, StampRefused, failure_for_refusal,
        finish_sso_return, is_allowed_next, is_safe_redirect_target, make_redirect_url,
        next_with_login_error, post_login_redirect, refusal_failure, resulting_sso_stamp,
        seconds_until,
    };
    use crate::common::SessionExt;
    use crate::step_up::StepUpSessionExt;
    use crate::test_db::{insert_user, memory_db, services};

    /// `GET /sso/logout` is the deprecated operation: 405 with `Allow: POST`,
    /// no cookie, and the caller's session is still logged in afterwards.
    #[tokio::test]
    async fn get_sso_logout_is_405_and_leaves_the_session_logged_in() {
        use poem::session::{CookieConfig, MemoryStorage, ServerSession, Session};
        use poem::test::TestClient;
        use poem::{EndpointExt, Route, get, handler};
        use poem_openapi::OpenApiService;

        #[handler]
        fn login(session: &Session) {
            session.set("user", "alice");
        }

        #[handler]
        fn whoami(session: &Session) -> String {
            session.get::<String>("user").unwrap_or_default()
        }

        let app = Route::new()
            .at("/login", get(login))
            .at("/whoami", get(whoami))
            .nest("/api", OpenApiService::new(super::Api, "test", "0"))
            .with(ServerSession::new(
                CookieConfig::default(),
                MemoryStorage::new(),
            ));
        let cli = TestClient::new(app);

        let resp = cli.get("/login").send().await;
        resp.assert_status_is_ok();
        let cookie = resp
            .0
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(ToOwned::to_owned)
            .expect("the login sets a cookie");

        let resp = cli
            .get("/api/sso/logout")
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_status(poem::http::StatusCode::METHOD_NOT_ALLOWED);
        resp.assert_header("allow", "POST");
        resp.assert_header_is_not_exist("set-cookie");

        let resp = cli.get("/whoami").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        resp.assert_text("alice").await;
    }

    #[test]
    fn error_redirect_is_site_relative_and_escaped() {
        assert_eq!(
            make_redirect_url("", "No user matching a&b@example.com"),
            "/@warpgate?login_error=No+user+matching+a%26b%40example.com"
        );
    }

    /// A failed return on a host bound to an HTTP target, which serves no
    /// `/@warpgate` page, goes to that page on the control plane; a caller's
    /// safe `next` still wins.
    #[test]
    fn a_failure_without_next_goes_to_the_gateway_origin() {
        const CONTROL_PLANE: &str = "https://admin.example.test:8443";
        let failure = SsoFailure::new(SsoLoginError::SsoFailed, "reason");
        assert_eq!(
            failure.into_redirect_url_at(CONTROL_PLANE),
            "https://admin.example.test:8443/@warpgate?login_error=reason"
        );
        let mut failure = SsoFailure::new(SsoLoginError::SsoFailed, "reason");
        failure.return_to = Some((ORIGIN.to_string(), "/cove/login".to_string()));
        assert_eq!(
            failure.into_redirect_url_at(CONTROL_PLANE),
            format!("{ORIGIN}/cove/login?login_error=sso_failed")
        );
    }

    #[test]
    fn accepts_relative_paths() {
        assert!(is_safe_redirect_target("/@warpgate#/login"));
        assert!(is_safe_redirect_target("/foo/bar?x=1"));
    }

    #[test]
    fn rejects_anything_carrying_its_own_authority() {
        assert!(!is_safe_redirect_target("javascript:alert(1)"));
        assert!(!is_safe_redirect_target("data:text/html,<script>"));
        assert!(!is_safe_redirect_target("//evil.com"));
        assert!(!is_safe_redirect_target("/\\evil.com"));
        assert!(!is_safe_redirect_target("ftp://example.com"));
        // Absolute http(s) URLs are rejected too: the origin comes from the SSO
        // return URL, never from the caller.
        assert!(!is_safe_redirect_target("https://evil.com/path"));
        assert!(!is_safe_redirect_target("http://evil.com"));
    }

    /// Warpgate at `cove.test` (also its cookie domain), its control plane at
    /// `portal.cove.test`, both on 443.
    fn origins() -> NextOrigins {
        NextOrigins {
            control: Some(("portal.cove.test".into(), 443)),
            cookie: Some(("cove.test".into(), 443)),
        }
    }

    #[test]
    fn the_allow_list_takes_what_it_should() {
        for next in [
            "/vms",
            "https://portal.cove.test/@warpgate",
            "https://cove.test/page?x=1#frag",
            "https://cove.test",
            "https://a.cove.test/page",
            "https://a.b.cove.test/page",
            "https://COVE.Test/page",
            "https://A.Cove.TEST/page",
            "HTTPS://cove.test/page",
            "https://cove.test:443/page",
        ] {
            assert!(is_allowed_next(next, &origins()), "{next}");
        }
    }

    #[test]
    fn the_allow_list_refuses_what_it_should() {
        for (why, next) in [
            ("lookalike suffix", "https://evilcove.test/x"),
            ("cookie domain as a suffix", "https://cove.test.evil.net/x"),
            ("outside host", "https://evil.example/x"),
            ("plain http", "http://cove.test/x"),
            ("userinfo", "https://user@cove.test/x"),
            ("userinfo with password", "https://user:pw@cove.test/x"),
            (
                "userinfo naming our host",
                "https://cove.test@evil.example/x",
            ),
            (
                "userinfo naming a lookalike",
                "https://cove.test:pw@evil.example/",
            ),
            ("scheme-relative", "//cove.test/x"),
            ("slash backslash", "/\\cove.test"),
            ("double backslash", "\\\\cove.test"),
            (
                "backslash in the authority",
                "https://evil.example\\@cove.test/",
            ),
            ("backslash after the scheme", "https:\\\\cove.test/"),
            ("one slash", "https:/cove.test/x"),
            ("three slashes", "https:///cove.test/x"),
            ("trailing dot", "https://cove.test./x"),
            ("wrong port", "https://cove.test:8443/x"),
            ("port on a subdomain", "https://a.cove.test:444/x"),
            (
                "port on the control host",
                "https://portal.cove.test:8443/x",
            ),
            ("ip literal", "https://127.0.0.1/x"),
            ("whitespace", "https://cove.test/x y"),
            ("leading space", " https://cove.test/x"),
            ("tab", "https://cove.test/\tx"),
            ("newline", "https://cove.test/\nx"),
            ("nul", "https://cove.test/\0"),
            ("encoded dot lookalike", "https://cove%2etest.evil.net/x"),
            ("empty label", "https://.cove.test/x"),
            ("empty inner label", "https://a..cove.test/x"),
            ("other scheme", "javascript:alert(1)"),
            ("empty", ""),
            ("bare scheme", "https://"),
        ] {
            assert!(!is_allowed_next(next, &origins()), "{why}: {next:?}");
        }
    }

    /// The port written in `http.external_host` is the control-plane host's, and
    /// its only one; the cookie domain keeps the external port. Nothing else is
    /// let in by it.
    #[tokio::test]
    async fn a_port_in_http_external_host_is_the_control_plane_hosts_own() {
        let origins = |http_external_host: &'static str| async move {
            let mut store = warpgate_common::WarpgateConfigStore {
                external_host: Some("cove.test".into()),
                ..Default::default()
            };
            store.http.external_host = Some(http_external_host.into());
            store.http.external_port = Some(9443);
            NextOrigins::from_config(&warpgate_common::WarpgateConfig { store }).await
        };

        // Outside the cookie domain and under it.
        for host in ["admin.example", "portal.cove.test"] {
            let with_port = origins(match host {
                "admin.example" => "admin.example:8443",
                _ => "portal.cove.test:8443",
            })
            .await;
            assert!(is_allowed_next(
                &format!("https://{host}:8443/x"),
                &with_port
            ));
            for refused in [
                format!("https://{host}/x"),
                format!("https://{host}:9443/x"),
                format!("https://{host}:8444/x"),
                format!("http://{host}:8443/x"),
                format!("https://a.{host}:8443/x"),
                format!("https://evil{host}:8443/x"),
                "https://cove.test:8443/x".to_string(),
                "https://a.cove.test:8443/x".to_string(),
                "https://evil.example:8443/x".to_string(),
            ] {
                assert!(!is_allowed_next(&refused, &with_port), "{refused}");
            }
            assert!(is_allowed_next("https://cove.test:9443/x", &with_port));
            assert!(is_allowed_next("https://a.cove.test:9443/x", &with_port));
        }

        let without_port = origins("admin.example").await;
        assert!(is_allowed_next(
            "https://admin.example:9443/x",
            &without_port
        ));
        assert!(!is_allowed_next("https://admin.example/x", &without_port));
    }

    #[test]
    fn idna_hosts_are_compared_as_punycode() {
        let origins = NextOrigins {
            control: None,
            cookie: Some(("xn--bcher-kva.test".into(), 443)),
        };
        assert!(is_allowed_next("https://b\u{fc}cher.test/x", &origins));
        assert!(is_allowed_next("https://www.b\u{fc}cher.test/x", &origins));
        assert!(!is_allowed_next("https://bucher.test/x", &origins));
    }

    #[test]
    fn nothing_absolute_is_allowed_without_a_configured_host() {
        let none = NextOrigins::default();
        assert!(!is_allowed_next("https://cove.test/x", &none));
        assert!(is_allowed_next("/vms", &none));
    }

    #[test]
    fn an_allowed_absolute_next_is_the_redirect_as_it_is() {
        assert_eq!(
            post_login_redirect(
                Some("https://a.cove.test/page?x=1"),
                "https://gate.example",
                &origins()
            ),
            "https://a.cove.test/page?x=1"
        );
        assert_eq!(
            post_login_redirect(
                Some("https://evil.example/x"),
                "https://gate.example",
                &origins()
            ),
            "https://gate.example/@warpgate#/login"
        );
    }

    #[test]
    fn an_allowed_absolute_next_is_returned_in_canonical_form() {
        let origins = NextOrigins {
            control: None,
            cookie: Some(("xn--bcher-kva.test".into(), 443)),
        };
        assert_eq!(
            post_login_redirect(
                Some("https://WWW.B\u{dc}cher.test/Page"),
                "https://gate.example",
                &origins
            ),
            "https://www.xn--bcher-kva.test/Page"
        );
    }

    /// A `next` stays site-relative however it is decoded: every form that
    /// could name an authority, in any layer of percent-encoding, is refused.
    #[test]
    fn rejects_a_next_that_is_not_site_relative_once_decoded() {
        for next in [
            // Not a single leading `/`.
            "",
            "evil.com",
            "//evil.com",
            "/\\evil.com",
            "\\\\evil.com",
            // A backslash anywhere.
            "/a\\b",
            "/a/\\evil.com",
            // An encoded `/` or `\`, either case, decoded or double-encoded.
            "/%2fevil.com",
            "/%2Fevil.com",
            "%2F%2Fevil.com",
            "/a%2fb",
            "/%5cevil.com",
            "/%5Cevil.com",
            "/%252fevil.com",
            "/%252F%252Fevil.com",
            "%252F%252Fevil.com",
            "/%255cevil.com",
            "/%25252fevil.com",
            // A user part.
            "/@evil.com",
            "/a@evil.com",
            "/%40evil.com",
            "/%2540evil.com",
            "/@warpgate@evil.com",
            "/@warpgateevil.com",
            // A scheme.
            "javascript:alert(1)",
            "https://evil.com",
            "%68ttps://evil.com",
            // Control characters, raw and encoded.
            "/a\nb",
            "/a\tb",
            "/\u{7f}",
            "/%0a/evil.com",
            "/%09/evil.com",
            "/%00",
            "/%250a",
            // Not UTF-8 once decoded.
            "/%ff",
            // The query's one relaxation is an encoded `/`: the path and the
            // fragment keep it refused, at every layer.
            "/%252f..",
            "/a%252f..",
            "/%5C%5Cevil",
            "/user@evil.example",
            "//evil.example?x",
            "/@warpgate#/a%2Fb",
            "/a#%2f",
            "/a#b%252Fc",
            "/a?b#%2F",
            // The split is made once, on `next` as received, so an encoded
            // `?` or `#` never ends the path: what follows it stays path,
            // however often it is decoded.
            "/x%3F%2F%2Fevil",
            "/x%253F%25252F",
            "/x%23%2F",
            "/a%3F%2f",
            "/a%3Fx=%2F%2Fevil",
            "/a%253Fx=%252F%252Fevil",
            "/a%253F%252F%252Fevil",
            "/a%3F@evil.example",
            // A query refuses the rest: `@`, a backslash (raw or `%5c`) and a
            // control character, at every layer.
            "/@warpgate/x?email=a@b.example",
            "/a?b=%40c",
            "/a?b=%2540c",
            "/x?y\\z",
            "/x#y\\z",
            "/x?y%5Cz",
            "/x?y%255cz",
            "/x?y\nz",
            "/x?y%0az",
            "/x?y%250az",
            "/p?u=%5Cevil",
            // Not UTF-8 once decoded, in a query.
            "/a?b=%ff",
        ] {
            assert!(!is_safe_redirect_target(next), "{next:?} was accepted");
        }
    }

    /// The authorize link of cove's CLI sign-in, with its loopback
    /// `redirect_uri` encoded in the query (as it travels in `next`).
    const COVE_AUTHORIZE_NEXT: &str = "/oauth/authorize?response_type=code&client_id=cove-cli\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A59716%2Fcallback\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
         &code_challenge_method=S256&state=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// A query may carry an encoded `/` (an OAuth `redirect_uri`, say), at
    /// any layer; nothing else of it, nor of the path or fragment, relaxes.
    #[test]
    fn accepts_a_next_whose_query_carries_an_encoded_url() {
        for next in [
            COVE_AUTHORIZE_NEXT,
            "/a?b=%252F",
            "/path?x=%252F",
            "/p?next=%2F%2Fevil.example",
            "/p?u=%2f",
            "/@warpgate/x?u=%2F",
            "/p?u=%25252F#top",
            // An encoded `?` or `#` in the query is just query.
            "/p?u=%3F%23%2F",
        ] {
            assert!(is_safe_redirect_target(next), "{next:?} was refused");
        }
    }

    /// Warpgate's own pages, the `next` the login page carries back to a
    /// request on the control plane, and ordinary page paths stay accepted.
    #[test]
    fn accepts_warpgate_pages_and_ordinary_paths() {
        for next in [
            "/@warpgate",
            "/@warpgate/handoff/start?challenge=0123456789abcdef",
            "/@warpgate#/login",
            "/@warpgate?x=1",
            "/",
            "/page?x=1&y=%20z",
            "/cove/login#top",
        ] {
            assert!(is_safe_redirect_target(next), "{next:?} was refused");
        }
    }

    #[test]
    fn redirect_is_resolved_against_the_return_origin() {
        assert_eq!(
            post_login_redirect(
                Some("/foo?x=1"),
                "https://gate.example:8888",
                &NextOrigins::default()
            ),
            "https://gate.example:8888/foo?x=1"
        );
    }

    /// The SSO return (`post_login_redirect`, `into_redirect_url`) and the
    /// SSO entry (`is_allowed_next`) take the encoded-URL query too, and the
    /// redirect carries `next` byte for byte: no decode, no re-serialising.
    #[test]
    fn the_sso_routes_carry_an_encoded_url_in_the_query_unchanged() {
        assert_eq!(
            post_login_redirect(
                Some(COVE_AUTHORIZE_NEXT),
                "https://gate.example:8888",
                &NextOrigins::default()
            ),
            format!("https://gate.example:8888{COVE_AUTHORIZE_NEXT}")
        );
        assert!(is_allowed_next(COVE_AUTHORIZE_NEXT, &origins()));
        let (before_query, query) = COVE_AUTHORIZE_NEXT.split_once('?').unwrap();
        assert_eq!(
            failure_url(SsoLoginError::AccessDenied, Some(COVE_AUTHORIZE_NEXT)),
            format!("{ORIGIN}{before_query}?{query}&login_error=access_denied")
        );
        // The path and the fragment stay strict on the same routes.
        for next in ["/x%3F%2F%2Fevil", "/@warpgate#/a%2Fb", "/a?b=@c"] {
            assert!(!is_allowed_next(next, &origins()), "{next}");
            assert_eq!(
                post_login_redirect(Some(next), ORIGIN, &NextOrigins::default()),
                format!("{ORIGIN}/@warpgate#/login")
            );
        }
    }

    #[test]
    fn rejected_targets_fall_back_to_the_login_page_on_the_return_origin() {
        for next in [
            Some("https://evil.com/path"),
            Some("//evil.com"),
            Some("javascript:alert(1)"),
            None,
        ] {
            assert_eq!(
                post_login_redirect(next, "https://gate.example", &NextOrigins::default()),
                "https://gate.example/@warpgate#/login",
                "{next:?} must not leave the return origin"
            );
        }
    }

    const ORIGIN: &str = "https://gate.example";

    fn failure_url(code: SsoLoginError, next: Option<&str>) -> String {
        let mut failure = SsoFailure::new(code, "reason");
        failure.return_to = next.map(|next| (ORIGIN.to_string(), next.to_string()));
        failure.into_redirect_url()
    }

    #[test]
    fn codes_are_the_stable_wire_strings() {
        assert_eq!(SsoLoginError::IpBlocked.code(), "ip_blocked");
        assert_eq!(SsoLoginError::SsoFailed.code(), "sso_failed");
        assert_eq!(SsoLoginError::NoMatchingUser.code(), "no_matching_user");
        assert_eq!(SsoLoginError::AccessDenied.code(), "access_denied");
    }

    #[test]
    fn each_code_returns_to_a_safe_next_on_the_return_origin() {
        for (code, wire) in [
            (SsoLoginError::SsoFailed, "sso_failed"),
            (SsoLoginError::NoMatchingUser, "no_matching_user"),
            (SsoLoginError::AccessDenied, "access_denied"),
        ] {
            assert_eq!(
                failure_url(code, Some("/cove/login")),
                format!("{ORIGIN}/cove/login?login_error={wire}")
            );
        }
    }

    #[test]
    fn ip_blocked_carries_retry_after() {
        let failure = SsoFailure::new(SsoLoginError::IpBlocked, "blocked").with_retry_after(120);
        let failure = SsoFailure {
            return_to: Some((ORIGIN.to_string(), "/cove/login".to_string())),
            ..failure
        };
        assert_eq!(
            failure.into_redirect_url(),
            format!("{ORIGIN}/cove/login?login_error=ip_blocked&retry_after=120")
        );
    }

    #[test]
    fn retry_after_is_only_ever_sent_for_ip_blocked() {
        for code in [
            SsoLoginError::SsoFailed,
            SsoLoginError::NoMatchingUser,
            SsoLoginError::AccessDenied,
        ] {
            let failure = SsoFailure {
                return_to: Some((ORIGIN.to_string(), "/cove/login".to_string())),
                ..SsoFailure::new(code, "reason").with_retry_after(120)
            };
            assert!(!failure.into_redirect_url().contains("retry_after"));
        }
    }

    #[test]
    fn a_plus_in_a_name_decodes_to_a_space_so_it_is_another_key() {
        // `+` is a space in form encoding: `login_error+` is `login_error `,
        // not `login_error`, so it is kept and the real code is still added once.
        assert_eq!(
            next_with_login_error("/login?login_error+=x", SsoLoginError::SsoFailed, None),
            "/login?login_error+=x&login_error=sso_failed"
        );
    }

    #[test]
    fn appends_with_ampersand_when_next_has_a_query() {
        assert_eq!(
            next_with_login_error("/login?a=1", SsoLoginError::SsoFailed, None),
            "/login?a=1&login_error=sso_failed"
        );
    }

    #[test]
    fn appends_with_question_mark_when_next_has_no_query() {
        assert_eq!(
            next_with_login_error("/login", SsoLoginError::SsoFailed, None),
            "/login?login_error=sso_failed"
        );
    }

    #[test]
    fn strips_a_login_error_and_retry_after_the_caller_already_set() {
        assert_eq!(
            next_with_login_error(
                "/login?login_error=forged&a=1&retry_after=999&b=2",
                SsoLoginError::AccessDenied,
                None
            ),
            "/login?a=1&b=2&login_error=access_denied"
        );
        assert_eq!(
            next_with_login_error(
                "/login?login_error=forged&retry_after=999",
                SsoLoginError::SsoFailed,
                None
            ),
            "/login?login_error=sso_failed"
        );
    }

    #[test]
    fn strips_a_percent_encoded_login_error_and_retry_after() {
        assert_eq!(
            next_with_login_error(
                "/login?login%5Ferror=forged&a=1&%72etry_after=999",
                SsoLoginError::SsoFailed,
                None
            ),
            "/login?a=1&login_error=sso_failed"
        );
    }

    #[test]
    fn the_query_goes_before_a_fragment() {
        assert_eq!(
            next_with_login_error("/login?a=1#top", SsoLoginError::SsoFailed, None),
            "/login?a=1&login_error=sso_failed#top"
        );
    }

    #[test]
    fn unsafe_or_missing_next_falls_back_to_the_warpgate_page() {
        for next in [
            None,
            Some("https://evil.com/path"),
            Some("//evil.com"),
            Some("javascript:alert(1)"),
        ] {
            assert_eq!(
                failure_url(SsoLoginError::NoMatchingUser, next),
                "/@warpgate?login_error=reason",
                "{next:?} must keep today's login page"
            );
        }
    }

    #[test]
    fn a_locked_account_reports_sso_failed_not_its_lock() {
        let return_to = Some((ORIGIN.to_string(), "/cove/login".to_string()));
        let url =
            failure_for_refusal(LoginRefusal::UserLocked, None, &return_to).into_redirect_url();
        assert_eq!(url, format!("{ORIGIN}/cove/login?login_error=sso_failed"));
        assert!(!url.contains("lock"));
    }

    #[test]
    fn a_blocked_address_reports_ip_blocked_with_the_time_left() {
        let return_to = Some((ORIGIN.to_string(), "/cove/login".to_string()));
        let until = OffsetDateTime::now_utc() + time::Duration::seconds(300);
        let url = failure_for_refusal(LoginRefusal::IpBlocked, Some(until), &return_to)
            .into_redirect_url();
        let prefix = format!("{ORIGIN}/cove/login?login_error=ip_blocked&retry_after=");
        let seconds: u64 = url
            .strip_prefix(&prefix)
            .unwrap_or_else(|| panic!("{url}"))
            .parse()
            .unwrap();
        assert!((295..=300).contains(&seconds), "{seconds}");
        // A block whose expiry could not be read still reports the address.
        assert_eq!(
            failure_for_refusal(LoginRefusal::IpBlocked, None, &return_to).into_redirect_url(),
            format!("{ORIGIN}/cove/login?login_error=ip_blocked")
        );
    }

    #[test]
    fn a_passed_block_reports_zero_seconds_left() {
        assert_eq!(
            seconds_until(OffsetDateTime::now_utc() - time::Duration::seconds(5)),
            0
        );
    }

    /// The block ended between the refusal and the look-up of its expiry.
    #[tokio::test]
    async fn a_block_that_ends_during_the_check_reports_zero_seconds_left() {
        let services = protected_services(2, 100).await;
        let ip = "192.0.2.10".parse().unwrap();
        assert!(
            services
                .login_protection
                .check_ip_blocked(&ip)
                .await
                .unwrap()
                .is_none()
        );
        let return_to = Some((ORIGIN.to_string(), "/cove/login".to_string()));
        assert_eq!(
            refusal_failure(&services, Some(ip), LoginRefusal::IpBlocked, &return_to)
                .await
                .into_redirect_url(),
            format!("{ORIGIN}/cove/login?login_error=ip_blocked&retry_after=0")
        );
    }

    /// Services over a database with login protection on, a user `alice`, and
    /// the given per-address and per-username attempt limits.
    async fn protected_services(ip_max: i32, user_max: i32) -> warpgate_core::Services {
        let db = memory_db().await;
        insert_user(&db, UserId(Uuid::new_v4()), "alice").await;
        let mut params = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        params.login_protection_enabled = Set(true);
        params.lp_ip_max_attempts = Set(ip_max);
        params.lp_ip_time_window_seconds = Set(3600);
        params.lp_ip_base_block_duration_seconds = Set(600);
        params.lp_ip_max_block_duration_seconds = Set(3600);
        params.lp_user_max_attempts = Set(user_max);
        params.lp_user_time_window_seconds = Set(3600);
        params.lp_user_auto_unlock = Set(true);
        params.lp_user_lockout_duration_seconds = Set(3600);
        params.lp_user_exempt_admins = Set(false);
        params.update(&db).await.unwrap();
        services(db).await
    }

    /// A rejected SSO credential, counted by login protection as the
    /// credential gate counts it.
    async fn fail_login(services: &warpgate_core::Services, ip: &str, username: &str) {
        services
            .login_protection
            .note_failed_login(ip.parse().unwrap(), username, Protocol::Http, "sso")
            .await;
    }

    /// The redirect the credential gate sends a login to when login protection
    /// refuses it, or `None` when the login is admitted.
    async fn refused_url(
        services: &warpgate_core::Services,
        client_ip: Option<&str>,
        username: &str,
    ) -> Option<String> {
        let client_ip = client_ip.map(|ip| ip.parse().unwrap());
        let refusal = match services
            .login_protection
            .ensure_login_allowed(client_ip, username)
            .await
        {
            Ok(()) => return None,
            Err(WarpgateError::LoginRefused(refusal)) => refusal,
            Err(error) => panic!("{error:?}"),
        };
        let return_to = Some((ORIGIN.to_string(), "/cove/login".to_string()));
        Some(
            refusal_failure(services, client_ip, refusal, &return_to)
                .await
                .into_redirect_url(),
        )
    }

    /// The round trip behind `a_locked_account_reports_sso_failed_not_its_lock`,
    /// through a real database: failed logins lock the account, and the
    /// refusal reaches the caller as `sso_failed`.
    #[tokio::test]
    async fn failed_logins_lock_the_account_and_the_refusal_reports_sso_failed() {
        let services = protected_services(100, 2).await;
        for _ in 0..2 {
            fail_login(&services, "192.0.2.10", "alice").await;
        }
        assert!(
            services
                .login_protection
                .check_user_locked("alice")
                .await
                .unwrap()
                .is_some(),
            "the account is locked"
        );

        let url = refused_url(&services, Some("192.0.2.10"), "alice")
            .await
            .expect("the locked account is refused");

        assert_eq!(url, format!("{ORIGIN}/cove/login?login_error=sso_failed"));
        assert!(!url.contains("lock"));
    }

    /// Failed logins from one address block it, and the refusal reports
    /// `ip_blocked` for that address only.
    #[tokio::test]
    async fn failed_logins_block_the_address_and_the_refusal_reports_ip_blocked_for_it_only() {
        let services = protected_services(2, 100).await;
        fail_login(&services, "192.0.2.10", "alice").await;
        fail_login(&services, "192.0.2.10", "alice").await;

        let blocked = refused_url(&services, Some("192.0.2.10"), "alice")
            .await
            .expect("the blocked address is refused");

        assert!(
            blocked.starts_with(&format!(
                "{ORIGIN}/cove/login?login_error=ip_blocked&retry_after="
            )),
            "{blocked}"
        );
        assert_eq!(
            refused_url(&services, Some("192.0.2.11"), "alice").await,
            None
        );
    }

    /// The credential gate checks the address it is given and no other: an
    /// unknown address is not read as a blocked one.
    #[tokio::test]
    async fn the_credential_gate_reads_the_given_address_only() {
        let services = protected_services(2, 100).await;
        fail_login(&services, "192.0.2.10", "alice").await;
        fail_login(&services, "192.0.2.10", "alice").await;

        assert!(
            refused_url(&services, Some("192.0.2.10"), "alice")
                .await
                .is_some()
        );
        assert_eq!(
            refused_url(&services, Some("192.0.2.11"), "alice").await,
            None
        );
        assert_eq!(refused_url(&services, None, "alice").await, None);
    }

    /// A structurally valid ID token; nothing here checks its signature.
    const ID_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6InN1YmplY3QtMSIsImF1ZCI6WyJjbGllbnQiXSwiZXhwIjo0MTAyNDQ0ODAwLCJpYXQiOjE3MDAwMDAwMDB9.c2lnbmF0dXJl";

    /// The provider reports `alice@example.com` as a member of `groups`.
    fn sso_response(groups: &[&str]) -> SsoLoginResponse {
        SsoLoginResponse {
            name: None,
            email: Some("alice@example.com".into()),
            email_verified: Some(true),
            access_roles: Some(groups.iter().map(|group| (*group).to_string()).collect()),
            admin_roles: None,
            id_token: ID_TOKEN.parse().unwrap(),
            auth_time: None,
            subject: "subject-1".into(),
            sid: None,
            preferred_username: None,
        }
    }

    fn hours(h: u64) -> std::time::Duration {
        std::time::Duration::from_secs(h * 3600)
    }

    fn alice() -> AuthStateUserInfo {
        AuthStateUserInfo {
            id: UserId(Uuid::from_u128(1)),
            username: "alice".into(),
        }
    }

    fn bob() -> AuthStateUserInfo {
        AuthStateUserInfo {
            id: UserId(Uuid::from_u128(2)),
            username: "bob".into(),
        }
    }

    fn user_session(user: AuthStateUserInfo) -> poem::session::Session {
        let session = poem::session::Session::default();
        session.set_auth(warpgate_common_http::SessionAuthorization::User {
            user_id: user.id,
            username: user.username,
        });
        session
    }

    fn response_with(auth_time: Option<i64>) -> SsoLoginResponse {
        SsoLoginResponse {
            auth_time,
            ..sso_response(&[])
        }
    }

    /// Alice returns with a fresh login; Bob then returns on the same session
    /// with no `auth_time`, or a stale one. Alice's stamp is not Bob's.
    #[test]
    fn another_users_return_does_not_inherit_the_sessions_stamp() {
        let now = time::OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let session = user_session(alice());

        let first = resulting_sso_stamp(
            &session,
            &alice(),
            &response_with(Some(t - 10)),
            t,
            false,
            now,
            Some(hours(12)),
        );
        let stamp = first.ok().flatten().expect("alice's return is accepted");
        assert_eq!(stamp, t - 10);
        session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(stamp).unwrap());

        for auth_time in [None, Some(t - 20 * 3600)] {
            let bob = resulting_sso_stamp(
                &session,
                &bob(),
                &response_with(auth_time),
                t,
                false,
                now,
                Some(hours(12)),
            );
            assert!(bob.is_err(), "bob must not ride on alice's stamp");
        }

        // Nor another account that has the name now.
        let next_holder = AuthStateUserInfo {
            id: UserId(Uuid::from_u128(3)),
            ..alice()
        };
        let result = resulting_sso_stamp(
            &session,
            &next_holder,
            &response_with(None),
            t,
            false,
            now,
            Some(hours(12)),
        );
        assert!(result.is_err(), "the stamp went by name");

        // The same user's return with no `auth_time` keeps the stamp.
        let again = resulting_sso_stamp(
            &session,
            &alice(),
            &response_with(None),
            t,
            false,
            now,
            Some(hours(12)),
        );
        assert_eq!(again.ok().flatten(), Some(t - 10));
    }

    /// Without step-up another user's return is accepted but leaves no stamp,
    /// so the caller clears the previous user's.
    #[test]
    fn another_users_return_without_step_up_leaves_no_stamp() {
        let now = time::OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let session = user_session(alice());
        session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(t - 10).unwrap());

        let bob = resulting_sso_stamp(&session, &bob(), &response_with(None), t, false, now, None);
        assert_eq!(bob.ok(), Some(None));
    }

    /// A login `interval - 5 s` old is inside the interval but not inside
    /// `max_age`: refused. One inside `max_age` is accepted.
    #[test]
    fn a_return_needs_an_auth_time_inside_max_age() {
        let now = time::OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let interval = hours(12);
        let session = user_session(alice());

        let near_edge = response_with(Some(t - 12 * 3600 + 5));
        assert!(
            resulting_sso_stamp(
                &session,
                &alice(),
                &near_edge,
                t,
                false,
                now,
                Some(interval)
            )
            .is_err()
        );
        let inside = response_with(Some(t - 10 * 3600));
        assert_eq!(
            resulting_sso_stamp(&session, &alice(), &inside, t, false, now, Some(interval))
                .ok()
                .flatten(),
            Some(t - 10 * 3600)
        );
    }

    /// What a forced return (round started at `t - 5`) by alice, who holds
    /// `previous` as her stamp, yields for `auth_time`.
    fn forced_return(
        auth_time: Option<i64>,
        previous: Option<i64>,
        step_up_interval: Option<std::time::Duration>,
    ) -> Result<Option<i64>, StampRefused> {
        let now = time::OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let session = user_session(alice());
        if let Some(previous) = previous {
            session.set_last_sso_at(time::OffsetDateTime::from_unix_timestamp(previous).unwrap());
        }
        resulting_sso_stamp(
            &session,
            &alice(),
            &response_with(auth_time),
            t - 5,
            true,
            now,
            step_up_interval,
        )
    }

    /// Where the browser lands for a refused return whose `next` is `next`,
    /// with the gateway page under a control-plane origin.
    fn refusal_url(cause: StampRefused, next: &str) -> String {
        cause
            .into_failure(&Some((ORIGIN.to_string(), next.to_string())))
            .into_redirect_url_at("https://control.example")
    }

    fn login_error_text(url: &str) -> String {
        let query = url
            .strip_prefix("https://control.example/@warpgate?")
            .unwrap_or_else(|| panic!("not on the gateway page: {url}"));
        let mut pairs = url::form_urlencoded::parse(query.as_bytes());
        let (key, value) = pairs.next().expect("a login_error pair");
        assert_eq!(key, "login_error");
        assert!(pairs.next().is_none(), "only login_error: {url}");
        value.into_owned()
    }

    /// A refused forced return ends on Warpgate's own page naming the
    /// cause, for a relative `next` and for an absolute one.
    fn assert_ends_on_gateway(cause: StampRefused, naming: &str) {
        for next in ["/cove/login", "https://app.example/cove/login"] {
            let url = refusal_url(cause, next);
            let text = login_error_text(&url);
            assert!(
                text.contains(naming),
                "{cause:?} text {text:?} lacks {naming:?}"
            );
            assert!(!url.contains(next), "{cause:?} went back to {next}: {url}");
            assert!(
                !url.contains("login_error=sso_failed"),
                "{cause:?} used the code: {url}"
            );
        }
    }

    #[test]
    fn a_forced_return_with_no_auth_time_is_refused_naming_the_missing_sign_in_time() {
        for step_up in [None, Some(hours(12))] {
            assert_eq!(
                forced_return(None, None, step_up),
                Err(StampRefused::NoSignInTime)
            );
        }
        assert_ends_on_gateway(StampRefused::NoSignInTime, "no sign-in time");
    }

    #[test]
    fn a_forced_return_older_than_its_start_is_refused_as_not_signed_in_again() {
        let t = time::OffsetDateTime::now_utc().unix_timestamp();
        // The round started at `t - 5`: just beyond the tolerance is stale.
        let stale = t - 5 - FORCED_SSO_SKEW_SECS - 1;
        assert_eq!(
            forced_return(Some(stale), None, None),
            Err(StampRefused::NotSignedInAgain)
        );
        assert_ends_on_gateway(StampRefused::NotSignedInAgain, "did not sign you in again");
    }

    #[test]
    fn a_forced_return_not_newer_than_the_previous_stamp_is_refused_as_not_signed_in_again() {
        let t = time::OffsetDateTime::now_utc().unix_timestamp();
        for auth_time in [t, t - 3] {
            assert_eq!(
                forced_return(Some(auth_time), Some(t), None),
                Err(StampRefused::NotSignedInAgain),
                "auth_time {auth_time}"
            );
        }
    }

    #[test]
    fn a_forced_return_from_the_future_is_refused_as_not_signed_in_again() {
        let t = time::OffsetDateTime::now_utc().unix_timestamp();
        assert_eq!(
            forced_return(Some(t + FORCED_SSO_SKEW_SECS + 60), None, None),
            Err(StampRefused::NotSignedInAgain)
        );
    }

    #[test]
    fn a_fresh_forced_return_is_accepted() {
        let t = time::OffsetDateTime::now_utc().unix_timestamp();
        assert_eq!(
            forced_return(Some(t - 2), None, Some(hours(12)))
                .ok()
                .flatten(),
            Some(t - 2)
        );
    }

    /// A stale step-up return is not a forced refusal: it still goes back to
    /// a safe relative `next` with the code, and to the gateway page for an
    /// absolute one.
    #[test]
    fn a_stale_step_up_return_still_goes_back_to_a_relative_next() {
        let now = time::OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let session = user_session(alice());
        let refused = resulting_sso_stamp(
            &session,
            &alice(),
            &response_with(Some(t - 20 * 3600)),
            t,
            false,
            now,
            Some(hours(12)),
        );
        assert_eq!(refused, Err(StampRefused::StepUpStale));
        assert_eq!(
            refusal_url(StampRefused::StepUpStale, "/cove/login"),
            format!("{ORIGIN}/cove/login?login_error=sso_failed")
        );
        let text = login_error_text(&refusal_url(
            StampRefused::StepUpStale,
            "https://app.example/cove/login",
        ));
        assert_eq!(
            text,
            "The SSO provider did not report a recent authentication"
        );
    }

    fn provider_config() -> SsoProviderConfig {
        serde_json::from_value(serde_json::json!({
            "name": "idp",
            "provider": {
                "type": "custom",
                "client_id": "client",
                "client_secret": "unused",
                "issuer_url": "https://idp.example.com",
                "scopes": [],
            },
        }))
        .unwrap()
    }

    /// `alice`, matched by her SSO e-mail, and a role `ops` she does not hold.
    async fn alice_without_ops() -> (warpgate_core::Services, UserId, RoleId) {
        let db = memory_db().await;
        let user_id = UserId(Uuid::new_v4());
        insert_user(&db, user_id, "alice").await;
        SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            provider: Set(Some("idp".into())),
            email: Set(Some("alice@example.com".into())),
            subject: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let role_id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set("ops".into()),
            description: Set(String::new()),
            is_default: Set(false),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        (services(db).await, user_id, role_id)
    }

    async fn holds_role(
        services: &warpgate_core::Services,
        user_id: UserId,
        role_id: RoleId,
    ) -> bool {
        UserRoleAssignment::Entity::find_active()
            .filter(UserRoleAssignment::Column::UserId.eq(user_id))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id))
            .one(&services.db)
            .await
            .unwrap()
            .is_some()
    }

    async fn finish(
        services: &warpgate_core::Services,
        user_id: UserId,
        refused: bool,
    ) -> Result<Result<String, SsoFailure>, WarpgateError> {
        finish_sso_return(
            services,
            &provider_config(),
            &sso_response(&["ops"]),
            &AuthStateUserInfo {
                id: user_id,
                username: "alice".into(),
            },
            refused,
            &Some((ORIGIN.to_string(), "/cove/login".to_string())),
            format!("{ORIGIN}/cove/home"),
        )
        .await
    }

    #[tokio::test]
    async fn an_admitted_sign_in_applies_the_provider_s_groups_and_redirects() {
        let (services, user_id, role_id) = alice_without_ops().await;

        let outcome = finish(&services, user_id, false).await.unwrap();

        assert_eq!(outcome.ok(), Some(format!("{ORIGIN}/cove/home")));
        assert!(holds_role(&services, user_id, role_id).await);
    }

    /// The provider's group changes are not held back by a refusal at
    /// completion; the refusal is then the generic denial.
    #[tokio::test]
    async fn a_refused_sign_in_still_applies_the_provider_s_groups() {
        let (services, user_id, role_id) = alice_without_ops().await;

        let outcome = finish(&services, user_id, true).await.unwrap();

        let failure = outcome.expect_err("the sign-in is refused");
        assert_eq!(failure.code, SsoLoginError::AccessDenied);
        assert_eq!(failure.reason, "Login denied");
        assert_eq!(
            failure.into_redirect_url(),
            format!("{ORIGIN}/cove/login?login_error=access_denied")
        );
        assert!(holds_role(&services, user_id, role_id).await);
    }

    mod return_stamp {
        //! The SSO return, from the provider's verified response on, behind
        //! the session middleware production uses: each sign-in stamps the
        //! browser session and raises its user session's shared stamp.
        use std::time::Duration;

        use poem::http::StatusCode;
        use poem::session::{ServerSession, Session};
        use poem::test::{TestClient, TestResponse};
        use poem::web::Data;
        use poem::{EndpointExt, FromRequest, Request, Route, get, handler};
        use poem_openapi::OpenApiService;
        use sea_orm::EntityTrait;
        use time::OffsetDateTime;
        use totp_rs::TOTP;
        use warpgate_common::UserSessionId;
        use warpgate_common::helpers::otp::{generate_key, generate_setup_url};
        use warpgate_common_http::auth::UnauthenticatedRequestContext;
        use warpgate_db_entities::{HttpSsoStamp, OtpCredential, User};

        use super::super::{VerifiedSso, complete_sso_return};
        use super::*;
        use crate::common::{SESSION_COOKIE_NAME, SessionExt, session_cookie_config};
        use crate::session::{SESSION_ID_SESSION_KEY, SessionStore};
        use crate::session_storage::SharedSessionStorage;
        use crate::step_up::{StepUpSessionExt, is_superseded};

        /// The provider returns `alice@example.com`, verified.
        #[handler]
        async fn sso_return(req: &Request, session: &Session) -> poem::Result<String> {
            let ctx =
                Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
            let sso = VerifiedSso {
                provider: "idp".into(),
                next_url: Some("/cove/home".into()),
                supports_single_logout: false,
                return_origin: ORIGIN.into(),
                started_at: OffsetDateTime::now_utc().unix_timestamp(),
                forced: false,
            };
            // The stamp is the provider's `auth_time`: the sign-in is
            // reported as just done.
            // `?auth_time=N` makes the provider report that time instead.
            let auth_time = req
                .uri()
                .query()
                .and_then(|query| query.strip_prefix("auth_time="))
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(|| OffsetDateTime::now_utc().unix_timestamp());
            let response = SsoLoginResponse {
                auth_time: Some(auth_time),
                ..sso_response(&[])
            };
            let outcome =
                complete_sso_return(req, session, &ctx, None, &sso, response, &None).await?;
            Ok(outcome.unwrap_or_else(|failure| format!("refused: {}", failure.reason)))
        }

        /// The browser session's user session and last sign-in stamp.
        #[handler]
        fn state(session: &Session) -> String {
            format!(
                "{} {}",
                session
                    .get_session_id()
                    .map(|id| id.0.to_string())
                    .unwrap_or_default(),
                session
                    .get_last_sso_at()
                    .map(|at| at.unix_timestamp().to_string())
                    .unwrap_or_default()
            )
        }

        fn session_cookie(resp: &TestResponse) -> Option<String> {
            resp.0
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .filter_map(|value| value.split(';').next())
                .find(|pair| pair.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
                .map(ToOwned::to_owned)
        }

        /// Runs the SSO return on the browser holding `cookie`: the cookie
        /// it holds afterwards, its user session and its stamp.
        async fn sign_in(
            cli: &TestClient<impl poem::Endpoint>,
            cookie: Option<String>,
        ) -> (String, UserSessionId, OffsetDateTime) {
            sign_in_reporting(cli, cookie, None).await
        }

        /// [`sign_in`], with the provider reporting `auth_time` (default: now).
        async fn sign_in_reporting(
            cli: &TestClient<impl poem::Endpoint>,
            cookie: Option<String>,
            auth_time: Option<i64>,
        ) -> (String, UserSessionId, OffsetDateTime) {
            let path = auth_time.map_or_else(
                || "/sso-return".to_owned(),
                |at| format!("/sso-return?auth_time={at}"),
            );
            let mut req = cli.get(path).header("host", "gate.example");
            if let Some(cookie) = &cookie {
                req = req.header("cookie", cookie);
            }
            let resp = req.send().await;
            resp.assert_status_is_ok();
            let cookie = session_cookie(&resp).or(cookie).expect("a session cookie");
            resp.assert_text(format!("{ORIGIN}/cove/home")).await;
            let resp = cli
                .get("/state")
                .header("host", "gate.example")
                .header("cookie", &cookie)
                .send()
                .await;
            resp.assert_status_is_ok();
            let text = resp.0.into_body().into_string().await.unwrap();
            let (id, stamp) = text.split_once(' ').unwrap();
            (
                cookie,
                UserSessionId(id.parse().expect("the session names its user session")),
                OffsetDateTime::from_unix_timestamp(stamp.parse().expect("a stamp")).unwrap(),
            )
        }

        /// Two SSO sign-ins on one browser session, a second apart (stamps
        /// are whole seconds): each stamps the session and its user
        /// session's shared stamp, and the second stamp is the later one.
        #[tokio::test]
        async fn each_sso_return_raises_the_shared_stamp() {
            let (services, _, _) = alice_without_ops().await;
            services.config.lock().await.store.sso_providers = vec![provider_config()];
            let db = services.db.clone();
            let ctx = UnauthenticatedRequestContext::new(services).await;
            let cli = TestClient::new(
                Route::new()
                    .at("/sso-return", get(sso_return))
                    .at("/state", get(state))
                    .data(SessionStore::new())
                    .data(SharedSessionStorage::new(db.clone()))
                    .data(ctx)
                    .with(ServerSession::new(
                        session_cookie_config(),
                        SharedSessionStorage::new(db.clone()),
                    )),
            );

            let (cookie, first_session, first) = sign_in(&cli, None).await;
            assert_eq!(
                HttpSsoStamp::latest(&db, first_session).await.unwrap(),
                Some(first)
            );

            tokio::time::sleep(Duration::from_millis(1100)).await;
            let (_, second_session, second) = sign_in(&cli, Some(cookie)).await;
            assert!(second > first, "{second} is not after {first}");
            assert_eq!(
                HttpSsoStamp::latest(&db, second_session).await.unwrap(),
                Some(second)
            );
            assert_eq!(second_session, first_session, "the user session changed");

            // A target-host session handed off with the first stamp is now
            // superseded; one with the second is not.
            let bound = Session::default();
            bound.set(SESSION_ID_SESSION_KEY, first_session);
            bound.set_last_sso_at(first);
            assert!(is_superseded(&bound, &db).await.unwrap());
            bound.set_last_sso_at(second);
            assert!(!is_superseded(&bound, &db).await.unwrap());
        }

        /// A non-forced return whose `auth_time` is the one already stamped,
        /// or older, leaves the session's stamp and the shared stamp where
        /// they were: a provider answering from its own session ends no
        /// target-host session.
        #[tokio::test]
        async fn an_unchanged_or_older_auth_time_does_not_raise_the_shared_stamp() {
            let (services, _, _) = alice_without_ops().await;
            services.config.lock().await.store.sso_providers = vec![provider_config()];
            let db = services.db.clone();
            let ctx = UnauthenticatedRequestContext::new(services).await;
            let cli = TestClient::new(
                Route::new()
                    .at("/sso-return", get(sso_return))
                    .at("/state", get(state))
                    .data(SessionStore::new())
                    .data(SharedSessionStorage::new(db.clone()))
                    .data(ctx)
                    .with(ServerSession::new(
                        session_cookie_config(),
                        SharedSessionStorage::new(db.clone()),
                    )),
            );

            let (mut cookie, user_session, first) = sign_in(&cli, None).await;
            for auth_time in [first.unix_timestamp(), first.unix_timestamp() - 60] {
                let (cookie_after, session_after, stamp) =
                    sign_in_reporting(&cli, Some(cookie), Some(auth_time)).await;
                cookie = cookie_after;
                assert_eq!(session_after, user_session, "the user session changed");
                assert_eq!(stamp, first, "auth_time {auth_time} moved the stamp");
                assert_eq!(
                    HttpSsoStamp::latest(&db, user_session).await.unwrap(),
                    Some(first),
                    "auth_time {auth_time} raised the shared stamp"
                );
            }

            let bound = Session::default();
            bound.set(SESSION_ID_SESSION_KEY, user_session);
            bound.set_last_sso_at(first);
            assert!(!is_superseded(&bound, &db).await.unwrap());
        }

        const CLIENT_IP_HEADER: &str = "x-client-ip";

        /// The SSO return and the OTP step of a node running `services`, for
        /// clients that name their address in [`CLIENT_IP_HEADER`].
        async fn sign_in_routes(services: &warpgate_core::Services) -> impl poem::Endpoint {
            {
                let mut config = services.config.lock().await;
                config.store.sso_providers = vec![provider_config()];
                config.store.http.client_ip_header = Some(CLIENT_IP_HEADER.into());
            }
            let storage = SharedSessionStorage::new(services.db.clone());
            Route::new()
                .at("/sso-return", get(sso_return))
                .nest(
                    "/api",
                    OpenApiService::new(crate::api::auth::Api, "test", "0"),
                )
                .data(SessionStore::new())
                .data(storage.clone())
                .data(UnauthenticatedRequestContext::new(services.clone()).await)
                .with(ServerSession::new(session_cookie_config(), storage))
        }

        async fn stored_subject(services: &warpgate_core::Services) -> Option<String> {
            SsoCredential::Entity::find()
                .one(&services.db)
                .await
                .unwrap()
                .expect("alice's credential")
                .subject
        }

        /// The provider's subject is kept for a sign-in that was accepted, not
        /// for one refused after the account was found.
        #[tokio::test]
        async fn only_an_accepted_sso_return_stores_the_subject() {
            let (services, user_id, _) = alice_without_ops().await;
            User::ActiveModel {
                id: Set(user_id),
                allowed_ip_ranges: Set(serde_json::json!(["192.0.2.0/24"])),
                ..Default::default()
            }
            .update(&services.db)
            .await
            .unwrap();
            let cli = TestClient::new(sign_in_routes(&services).await);
            let sign_in_from = async |ip: &str| {
                let resp = cli
                    .get("/sso-return")
                    .header("host", "gate.example")
                    .header(CLIENT_IP_HEADER, ip)
                    .send()
                    .await;
                resp.assert_status_is_ok();
                resp.0.into_body().into_string().await.unwrap()
            };

            let refused = sign_in_from("198.51.100.7").await;
            assert!(refused.contains("not in the allowed range"), "{refused}");
            assert_eq!(stored_subject(&services).await, None);

            let accepted = sign_in_from("192.0.2.7").await;
            assert_eq!(accepted, format!("{ORIGIN}/cove/home"));
            assert_eq!(
                stored_subject(&services).await.as_deref(),
                Some("subject-1")
            );
        }

        /// When a one-time password must follow SSO, the subject is stored with
        /// the step that completes the sign-in.
        #[tokio::test]
        async fn the_subject_is_stored_once_the_factor_after_sso_is_accepted() {
            let (services, user_id, _) = alice_without_ops().await;
            let key = generate_key();
            OtpCredential::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(user_id),
                secret_key: Set(key.expose_secret().clone()),
            }
            .insert(&services.db)
            .await
            .unwrap();
            User::ActiveModel {
                id: Set(user_id),
                credential_policy: Set(serde_json::json!({"http": ["sso", "otp"]})),
                ..Default::default()
            }
            .update(&services.db)
            .await
            .unwrap();
            let cli = TestClient::new(sign_in_routes(&services).await);

            let resp = cli
                .get("/sso-return")
                .header("host", "gate.example")
                .send()
                .await;
            resp.assert_status_is_ok();
            let cookie = session_cookie(&resp).expect("a session cookie");
            resp.assert_text(format!("{ORIGIN}/cove/home")).await;
            assert_eq!(stored_subject(&services).await, None);

            let submit_otp = async |otp: String| {
                cli.post("/api/auth/otp")
                    .header("host", "gate.example")
                    .header("cookie", &cookie)
                    .body_json(&serde_json::json!({ "otp": otp }))
                    .send()
                    .await
            };
            submit_otp("not-a-code".into())
                .await
                .assert_status(StatusCode::UNAUTHORIZED);
            assert_eq!(stored_subject(&services).await, None);

            let code = TOTP::from_url(generate_setup_url(&key, "alice").expose_secret())
                .unwrap()
                .generate_current()
                .unwrap();
            submit_otp(code).await.assert_status(StatusCode::CREATED);
            assert_eq!(
                stored_subject(&services).await.as_deref(),
                Some("subject-1")
            );
        }

        /// Finding the account of a verified login stores nothing by itself.
        #[tokio::test]
        async fn finding_the_account_of_an_sso_login_stores_no_subject() {
            let (services, user_id, _) = alice_without_ops().await;

            let (user, login) = services
                .resolve_and_map_sso_user(&provider_config(), &sso_response(&[]))
                .await
                .unwrap()
                .expect("alice");
            assert_eq!(user.id, user_id);
            assert_eq!(stored_subject(&services).await, None);

            services.record_accepted_sso_login(user.id, &login).await;
            assert_eq!(
                stored_subject(&services).await.as_deref(),
                Some("subject-1")
            );
        }
    }
}
