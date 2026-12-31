use core::str;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Context;
use http::{Method, StatusCode};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use poem::error::InternalServerError;
use poem::session::{CookieConfig, Session};
use poem::web::cookie::CookieJar;
use poem::web::{Data, Redirect};
use poem::{Endpoint, EndpointExt, FromRequest, IntoResponse, Request, Response};
use sea_orm::EntityTrait;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::{Instrument, info, warn};
use uuid::Uuid;
use warpgate_common::auth::{AuthResult, AuthState, AuthStateUserInfo, CredentialKind};
use warpgate_common::{Protocol, TargetId, UserId, UserSessionId, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
pub use warpgate_common_http::auth::is_localhost_host;
use warpgate_common_http::ext::{
    construct_control_plane_url, construct_external_url, is_navigation_request,
};
use warpgate_common_http::logging::{get_client_ip_addr, redacted_path};
use warpgate_common_http::ticket_query::without_ticket_query_param;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
    X_WARPGATE_CLUSTER_IDENTITY, X_WARPGATE_CLUSTER_IDENTITY_TOKEN, X_WARPGATE_TOKEN,
    is_cluster_peer_request,
};
use warpgate_core::live_streams::host_binding;
use warpgate_core::{ConfigProvider, State, WarpgateServerHandle, vet_credential_bearer};
use warpgate_db_entities::User;
use warpgate_sso::WarpgateIdToken;

use crate::app_names::{count_opening, request_app_name};
use crate::catchall::ticket_session_bound_host;
use crate::handoff::OpenedFor;
use crate::middleware::{
    SIGN_OUT_PATH, assert_mfa_setup_gate, credentials_refused_on_bound_host,
    is_session_bootstrap_path, is_sign_out_route, target_bound_to_request_host,
    warpgate_surface_path,
};
use crate::path_matcher::endpoint_pattern_matches;
use crate::session::SessionStore;
use crate::session_storage::SharedSessionStorage;
use crate::step_up::{StepUpSessionExt, is_session_step_up_stale};
use crate::unauthenticated_page::unauthenticated_page;

pub const PROTOCOL_NAME: Protocol = Protocol::Http;
static TARGET_SESSION_KEY: &str = "target_name";
pub static AUTH_SESSION_KEY: &str = "auth";
pub(crate) static BOUND_AUTH_SESSION_KEY: &str = "cove_bound_auth";
static BOUND_LOGIN_PROVIDER_SESSION_KEY: &str = "cove_bound_login_provider";
static AUTH_SSO_LOGIN_STATE: &str = "auth_sso_login_state";
pub static SESSION_COOKIE_NAME: &str = "warpgate-http-session";
/// The session cookie's name in the browser on a plain-HTTP loopback listener
/// (`http.plain_http_on_loopback`); see `LoopbackSessionCookieMiddleware`.
pub static LOOPBACK_SESSION_COOKIE_NAME: &str = "warpgate-loopback-session";
/// The session cookie's name in the browser on a TLS listener; see
/// `CookieGateMiddleware`.
pub static HOST_SESSION_COOKIE_NAME: &str = "__Host-warpgate-http-session";
/// The nonce of a target-host handoff (`crate::handoff`).
pub static HANDOFF_COOKIE_NAME: &str = "__Host-warpgate-handoff";

/// Every cookie name Warpgate owns. A target never sees one of these in a
/// request and never sets one in a response, whatever spelling it uses
/// ([`is_warpgate_cookie_name`]).
pub static WARPGATE_COOKIE_NAMES: [&str; 4] = [
    SESSION_COOKIE_NAME,
    LOOPBACK_SESSION_COOKIE_NAME,
    HOST_SESSION_COOKIE_NAME,
    HANDOFF_COOKIE_NAME,
];

/// The session cookie's shape — name and (absence of) signing — defined once:
/// the `ServerSession` middleware writes the cookie through this config, and
/// [`storage_session_id`] reads it back through the same one. `max_age` is
/// applied at the middleware wiring, where the write happens.
///
/// Never make this cookie `SameSite=Strict`. A page opened from a link with a
/// query ticket (a shared link clicked in another site or an e-mail) is
/// answered with a redirect that sets this cookie, and the browser follows it
/// in a navigation that began cross-site, in which it does not send a Strict
/// cookie: every such link would land unauthenticated, with its ticket
/// already spent. The cookie is `SameSite=Lax` instead: it is sent on a
/// top-level navigation from another site and across the base domain and its
/// subdomains (one site), but not on a form POST or a background request from
/// another site's page. In the browser it is the host-only
/// `__Host-warpgate-http-session` (`CookieGateMiddleware`), so it is sent to
/// the host that set it only.
/// The one flow this costs is an SSO provider that posts its response back
/// (`response_mode=form_post`, Apple): that POST arrives without the session,
/// so the handshake bound to it is not found and sign-in fails;
/// `WarpgateConfig::validate` warns when such a provider is configured.
///
/// The one exception is a plain-HTTP loopback listener, which the operator
/// opts into: there `LoopbackSessionCookieMiddleware` makes the browser's
/// cookie `SameSite=Strict`, so a ticket link opened from another site lands
/// unauthenticated.
pub fn session_cookie_config() -> CookieConfig {
    CookieConfig::default()
        .secure(false)
        .same_site(poem::web::cookie::SameSite::Lax)
        .name(SESSION_COOKIE_NAME)
}

/// A cookie name as poem reads it from a `Cookie` header: trimmed and
/// percent-decoded.
pub fn decoded_cookie_name(raw: &str) -> Cow<'_, str> {
    percent_decode_str(raw.trim()).decode_utf8_lossy()
}

/// Whether a raw cookie name reads as one of [`WARPGATE_COOKIE_NAMES`]: trimmed,
/// percent-decoded, trimmed again and compared ASCII case-insensitively, so a
/// look-alike spelling counts too. Used wherever a Warpgate cookie must not
/// cross the proxy or must be noticed; it is deliberately wider than the names
/// the session layer itself reads.
pub fn is_warpgate_cookie_name(raw: &str) -> bool {
    let name = decoded_cookie_name(raw);
    let name = name.trim();
    WARPGATE_COOKIE_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// The browser session's storage id from the request's cookie — poem keeps it
/// only there, never inside the session entries.
pub fn storage_session_id(jar: &CookieJar) -> Option<String> {
    session_cookie_config().get_cookie_value(jar)
}

/// Deferred rekey after authorization
pub struct SessionRotation {
    storage: SharedSessionStorage,
    stored_id: Option<String>,
}

impl SessionRotation {
    /// None if rotation not needed
    pub async fn for_request(req: &Request) -> Result<Option<Self>, WarpgateError> {
        // don't try to rotate forwarded reqs
        if is_cluster_peer_request(req) {
            return Ok(None);
        }
        let jar = <&CookieJar>::from_request_without_body(req)
            .await
            .context("CookieJar not in request")?;
        let storage = Data::<&SharedSessionStorage>::from_request_without_body(req)
            .await
            .context("SharedSessionStorage not in request")?;
        Ok(Some(Self {
            storage: (*storage).clone(),
            stored_id: storage_session_id(jar),
        }))
    }

    pub async fn apply(self, session: &Session) -> Result<(), WarpgateError> {
        self.storage
            .rotate_session_id(self.stored_id, session)
            .await
    }
}

pub fn host_is_subdomain_of_or_equal(host: &str, base_domain: &str) -> bool {
    let base = base_domain.trim_start_matches('.');
    host == base || host.ends_with(&format!(".{base}"))
}

/// Whether a request may present a session cookie, given the configured base
/// host: the base host itself, its subdomains, or localhost (for development
/// against a non-localhost deployment), or the host a ticket's own target is
/// bound to. `bound_host` is the binding of the target of the ticket session
/// presenting the cookie, given only when the request's host is served as that
/// target's host (`ticket_session_bound_host`); `None` for every other session
/// and host. The request's host must equal that hostname, ignoring only case
/// and the binding's port. Nothing wider: a binding does not authorize its
/// siblings, subdomains or loopback, and no other target's host counts.
/// A request whose host cannot be determined proves nothing and is refused —
/// this check must not fail open.
fn session_host_is_authorized(
    request_host: Option<&str>,
    base_host: &str,
    bound_host: Option<&str>,
) -> bool {
    let Some(host) = request_host else {
        return false;
    };
    host_is_subdomain_of_or_equal(host, base_host)
        || (is_localhost_host(host) && !is_localhost_host(base_host))
        || bound_host.is_some_and(|bound| {
            !host.is_empty() && warpgate_common::binding_hostname(bound).eq_ignore_ascii_case(host)
        })
}

/// Whether a state-changing (or WebSocket) request to Warpgate's own endpoints
/// came from a page on any other origin, so the session cookie it carries must
/// not count. The cookie is host-only and `SameSite=Lax`, but a target's host
/// under the same domain is the same site, so a browser still attaches it to
/// requests from target pages (and to top-level navigations from other
/// sites): `same-site` is no better than `cross-site`. Requests to a target
/// are not checked here but by `TargetOriginCheckMiddleware`. A request
/// without `Origin`, `Referer` or `Sec-Fetch-Site` did not
/// come from a browser page.
///
/// Only the host is compared. The listener speaks TLS only, so the scheme
/// adds nothing, and the port is routinely stripped or rewritten by reverse
/// proxies while Warpgate serves nothing on another port of the same host.
fn is_cross_origin_api_request(
    req: &Request,
    request_host: Option<&str>,
    accepted: &[url::Origin],
) -> bool {
    if warpgate_surface_path(req.uri().path()).is_none() {
        return false;
    }
    is_cross_origin_request(req, request_host, accepted)
}

/// The full origins (scheme, host and port) a page of Warpgate's own sends
/// requests from: the request's own, as Warpgate is reached
/// (`construct_external_url` for the request), and the configured external
/// URL's, which covers a proxy that rewrites the port.
pub(crate) async fn accepted_origins(
    req: &Request,
    config: &warpgate_common::WarpgateConfig,
) -> Vec<url::Origin> {
    let mut accepted = vec![];
    for for_request in [Some(req), None] {
        if let Ok(url) = construct_external_url(for_request, config, None).await {
            accepted.push(url.origin());
        }
    }
    accepted
}

/// [`is_cross_origin_api_request`] without the path test, for a caller that
/// has already decided the route is one of Warpgate's own (the origin check,
/// which runs under the `/@warpgate` mount and sees its path stripped).
///
/// Upstream compares only the host, to survive proxies that strip or rewrite
/// the port. Ours is stricter: the source's full origin must also be one of
/// `accepted` ([`accepted_origins`]), so another scheme or another port on
/// the same host - another service there - is another origin.
pub(crate) fn is_cross_origin_request(
    req: &Request,
    request_host: Option<&str>,
    accepted: &[url::Origin],
) -> bool {
    let headers = req.headers();

    let is_websocket = headers
        .get(http::header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));

    if req.method().is_safe() && !is_websocket {
        return false;
    }

    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"cross-site" || v.as_bytes() == b"same-site")
    {
        return true;
    }

    let Some(source) = headers
        .get(http::header::ORIGIN)
        .or_else(|| headers.get(http::header::REFERER))
    else {
        return false;
    };

    // An opaque ("null") or unparsable origin is never ours.
    let Some(source) = source.to_str().ok().and_then(|s| url::Url::parse(s).ok()) else {
        return true;
    };
    let host_differs = match (source.host_str(), request_host) {
        (Some(host), Some(request_host)) => !host.eq_ignore_ascii_case(request_host),
        _ => true,
    };
    host_differs || !accepted.contains(&source.origin())
}

/// restricted sessions are only allowed to access the API parts needed for login/logout and captive MFA flow
fn is_session_restricted_on_host(request_host: Option<&str>, control_plane_host: &str) -> bool {
    request_host.is_none_or(|host| {
        !host.eq_ignore_ascii_case(control_plane_host) && !is_localhost_host(host)
    })
}

#[derive(Serialize, Deserialize)]
pub struct SsoLoginState {
    pub token: WarpgateIdToken,
    pub provider: String,
    pub supports_single_logout: bool,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub sid: Option<String>,
}

impl SsoLoginState {
    pub fn login_provider(&self) -> LoginProvider {
        LoginProvider {
            name: self.provider.clone(),
            supports_single_logout: self.supports_single_logout,
        }
    }

    fn parse(json: &str) -> Option<Self> {
        serde_json::from_str(json).ok()
    }

    // HACK: for getting the session state out of an already serialized session
    pub fn from_session_entries(entries: &BTreeMap<String, serde_json::Value>) -> Option<Self> {
        Self::parse(entries.get(AUTH_SSO_LOGIN_STATE)?.as_str()?)
    }
}

/// Which SSO provider a login came through, and whether it named a sign-out
/// address at that login. A target-host session keeps this of the
/// control-plane sign-in it came from, never the ID token, so a request to the
/// target needs no lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginProvider {
    pub name: String,
    pub supports_single_logout: bool,
}

impl From<SsoLoginState> for LoginProvider {
    fn from(login: SsoLoginState) -> Self {
        Self {
            name: login.provider,
            supports_single_logout: login.supports_single_logout,
        }
    }
}

/// A browser session on a host bound to an HTTP target, given by a handoff
/// from the control plane (`crate::handoff`). It counts only for requests to
/// that target on that host ([`BoundSessionAuthorization::counts_on`]), and it
/// shares the user session of the control-plane sign-in it came from, so
/// signing out there ends it too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundSessionAuthorization {
    pub user_id: UserId,
    pub username: String,
    pub target_id: TargetId,
    pub hostname: String,
}

impl BoundSessionAuthorization {
    /// Whether this session counts for a request whose host is bound to
    /// `bound` (`(target id, binding)`, `None` for a host that is not bound),
    /// on `path`: a request proxied to its own target on its own host, the
    /// host-local sign-out, or the sign-out of the whole sign-in (which the
    /// host serves only when its target has that option, see
    /// `ManagementScopeMiddleware`). Never on Warpgate's other routes, and
    /// never on another host.
    pub fn counts_on(&self, bound: Option<(TargetId, &str)>, method: &Method, path: &str) -> bool {
        let Some((target_id, binding)) = bound else {
            return false;
        };
        if target_id != self.target_id
            || !warpgate_common::same_binding_hostname(binding, &self.hostname)
        {
            return false;
        }
        match warpgate_surface_path(path) {
            None => true,
            Some(path) => {
                method == Method::POST && (path == "/api/auth/logout" || path == SIGN_OUT_PATH)
            }
        }
    }

    pub fn as_session_authorization(&self) -> SessionAuthorization {
        SessionAuthorization::User {
            user_id: self.user_id,
            username: self.username.clone(),
        }
    }
}

/// Whether `session` is a target-host session only: it carries the bound
/// authorization and none of its own. Its user session id is the one it
/// shares with the control-plane sign-in, so a login started on it must not
/// use that id.
pub(crate) fn is_target_host_session(session: &Session) -> bool {
    session.get_auth().is_none() && session.get_bound_auth().is_some()
}

pub trait SessionExt {
    /// The target-host session's authorization, if this is one.
    fn get_bound_auth(&self) -> Option<BoundSessionAuthorization>;
    fn set_bound_auth(&self, auth: BoundSessionAuthorization);
    /// The provider of the sign-in a target-host session came from, if that
    /// was an SSO login. Absent from a session older than this entry.
    fn get_bound_login_provider(&self) -> Option<LoginProvider>;
    fn set_bound_login_provider(&self, provider: LoginProvider);
    fn get_target_name(&self) -> Option<String>;
    fn set_target_name(&self, target_name: String);
    fn get_auth(&self) -> Option<SessionAuthorization>;
    fn set_auth(&self, auth: SessionAuthorization);
    /// The Warpgate session id of this browser session, once one has been
    /// registered for it. Unlike [`session_id_for_login`] this never creates
    /// one.
    fn get_session_id(&self) -> Option<UserSessionId>;

    fn get_sso_login_state(&self) -> Option<SsoLoginState>;
    fn set_sso_login_state(&self, token: SsoLoginState);
}

impl SessionExt for Session {
    fn get_bound_auth(&self) -> Option<BoundSessionAuthorization> {
        self.get(BOUND_AUTH_SESSION_KEY)
    }

    fn set_bound_auth(&self, auth: BoundSessionAuthorization) {
        self.set(BOUND_AUTH_SESSION_KEY, auth);
        crate::session_storage::stamp_signed_in(self);
    }

    fn get_bound_login_provider(&self) -> Option<LoginProvider> {
        self.get(BOUND_LOGIN_PROVIDER_SESSION_KEY)
    }

    fn set_bound_login_provider(&self, provider: LoginProvider) {
        self.set(BOUND_LOGIN_PROVIDER_SESSION_KEY, provider);
    }

    fn get_target_name(&self) -> Option<String> {
        self.get(TARGET_SESSION_KEY)
    }

    fn set_target_name(&self, target_name: String) {
        self.set(TARGET_SESSION_KEY, target_name);
    }

    fn get_auth(&self) -> Option<SessionAuthorization> {
        self.get(AUTH_SESSION_KEY)
    }

    fn set_auth(&self, auth: SessionAuthorization) {
        self.set(AUTH_SESSION_KEY, auth);
        crate::session_storage::stamp_signed_in(self);
    }

    fn get_session_id(&self) -> Option<UserSessionId> {
        self.get(crate::session::SESSION_ID_SESSION_KEY)
    }

    fn get_sso_login_state(&self) -> Option<SsoLoginState> {
        SsoLoginState::parse(&self.get::<String>(AUTH_SSO_LOGIN_STATE)?)
    }

    fn set_sso_login_state(&self, state: SsoLoginState) {
        if let Ok(json) = serde_json::to_string(&state) {
            self.set(AUTH_SSO_LOGIN_STATE, json);
        }
    }
}

/// The host the session cookie is scoped to (as `Domain`, so its subdomains
/// share it), and the one a session cookie is accepted under: the configured
/// external host. `None` when no external host is set, so the cookie stays
/// host-only.
pub async fn session_cookie_base_host(config: &warpgate_common::WarpgateConfig) -> Option<String> {
    construct_external_url(None, config, None)
        .await
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
}

/// Whether the periodic SSO re-check (`step_up_interval.http`) applies to this
/// request, by path. It applies to everything on the `/@warpgate` surface (the
/// gateway API, the admin API and anything else served there) except the
/// session bootstrap paths: login, SSO start and return, logout and info. The
/// rule is "not on the allow-list", so a route added later is gated without
/// anyone remembering to list it.
pub fn step_up_applies_to(method: &http::Method, path: &str) -> bool {
    warpgate_surface_path(path).is_some()
        && !is_session_bootstrap_path(method, path)
        && !is_sso_auto_start(method, path)
}

/// `GET /api/sso/auto-start` only ever starts a login (see its handler), so a
/// stale session must be able to reach it like the other SSO start.
fn is_sso_auto_start(method: &http::Method, path: &str) -> bool {
    *method == http::Method::GET && warpgate_surface_path(path) == Some("/api/sso/auto-start")
}

/// The per-session SSO step-up check. If the session is authorized as a `User`
/// (not a ticket, not an API token, not the admin token or a cluster peer) and
/// the configured HTTP interval has elapsed since the last SSO handshake on
/// this session, logs the browser session out and returns `true`: the caller
/// then refuses the request (401 or a login redirect). A target-host session
/// is dropped alone, and its user's sign-in goes on. Tickets, tokens and
/// anonymous requests return `false` unchanged and cost nothing: the config
/// lock and the session read happen only on the `User` path. So does a request
/// passed on by another node: that node has checked the browser session, which
/// does not come with it.
pub async fn end_session_if_step_up_stale(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
) -> poem::Result<bool> {
    let RequestAuthorization::Session(session_auth @ SessionAuthorization::User { .. }) = &ctx.auth
    else {
        return Ok(false);
    };
    if is_cluster_peer_request(req) {
        return Ok(false);
    }
    // Absent config -> feature off, skip the session read entirely.
    let interval = http_step_up_interval(ctx.services()).await;
    if interval.is_none() {
        return Ok(false);
    }
    let session = <&Session>::from_request_without_body(req).await?;
    let last_sso_at = session.get_last_sso_at();
    if !is_session_step_up_stale(
        Some(session_auth),
        last_sso_at,
        interval,
        OffsetDateTime::now_utc(),
    ) {
        return Ok(false);
    }
    info!(
        username = %session_auth.username(),
        has_stamp = last_sso_at.is_some(),
        "HTTP step-up required: session last_sso_at is stale or missing"
    );
    if session.get_bound_auth().is_some() {
        // A target-host session shares its user session with the control plane
        // and every other bound host: drop only this host's browser session.
        // The caller then starts a new handoff, which carries the control
        // plane's stamp and sends the browser to sign in there if that is
        // stale too. Ending the login here would let any page on a sibling
        // host sign the user out everywhere.
        session.purge();
        return Ok(true);
    }
    force_step_up(req, session).await?;
    Ok(true)
}

/// The control plane's forced re-login when its session's SSO stamp is
/// stale: ends the login and what was opened from it on every node, then
/// clears the browser session for the login flow the caller sends it to.
///
/// A full logout rather than dropping only the auth claim: on 0.29.1 the
/// browser session's server handle stays attributed to this user, and a
/// cookie that no longer names the user is refused (401) by
/// `SessionStore::handle_for_request` on every route off the login path. The
/// login entry points would replace such a session
/// (`SessionStore::handle_for_login`), but the logout leaves nothing stale to
/// refuse or replace. SSO handshakes in flight live outside the Poem session,
/// so nothing the re-login needs is lost. The login is ended as in `logout`,
/// but the browser session is cleared, not purged: a purged session ignores
/// every later write in this request, and the caller goes on to the login
/// flow.
pub(crate) async fn force_step_up(req: &Request, session: &Session) -> poem::Result<()> {
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
    let session_middleware =
        Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req).await?;
    let keep = storage_session_id(<&CookieJar>::from_request_without_body(req).await?);
    // An error goes to the browser before anything is cleared: it stores nothing,
    // so the browser's next request tries again.
    crate::api::common::end_login_everywhere(
        session,
        keep.as_deref(),
        session_middleware.0,
        ctx.services(),
    )
    .await?;
    session.clear();
    Ok(())
}

/// The configured HTTP step-up interval; `None` when step-up is off.
pub(crate) async fn http_step_up_interval(
    services: &warpgate_core::Services,
) -> Option<std::time::Duration> {
    services
        .config
        .lock()
        .await
        .store
        .step_up_interval
        .as_ref()
        .and_then(|s| s.http)
}

/// Gate for every session-authenticated route on the `/@warpgate` surface,
/// run once in [`inject_request_authorization`] so no route can be added
/// outside it. See [`step_up_applies_to`] for what is exempt.
///
/// Returns `true` when the request must be refused. The caller answers 401 as
/// a response, not an error: `ServerSession` saves the session only when the
/// inner endpoint returns `Ok`, and the logout must reach the store.
async fn step_up_refuses(actx: &AuthenticatedRequestContext, req: &Request) -> poem::Result<bool> {
    // `uri()`, not `original_uri()`: this runs at the top of the route tree,
    // where the two agree on a request from the server, but a request built
    // in code (poem's test client) carries no original URI and reads as `/`,
    // which would leave every route ungated.
    if step_up_applies_to(req.method(), req.uri().path())
        && end_session_if_step_up_stale(req, actx).await?
    {
        return Ok(true);
    }
    Ok(false)
}

/// Run the per-request authentication gate.
///
/// Returns `Ok(Ok(output))` when the request is authenticated (the wrapped
/// endpoint was called), or `Ok(Err(req))` when it is not, handing the
/// untouched `Request` back so the caller can build a redirect or 401 (see
/// `page_auth`, which needs the request to compute an SSO auto-redirect).
pub async fn _inner_auth<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Result<E::Output, Request>> {
    let ctx = Option::<Data<&AuthenticatedRequestContext>>::from_request_without_body(&req).await?;
    let Some(ctx) = ctx else {
        return Ok(Err(req));
    };

    // Per-session SSO step-up gate: a stale `User` session is logged out and
    // the surrounding `page_auth` / `endpoint_auth` wrapper redirects to the
    // login page (or answers 401). See `end_session_if_step_up_stale`.
    if end_session_if_step_up_stale(&req, ctx.0).await? {
        return Ok(Err(req));
    }

    return ep.call(req).await.map(Ok);
}

// TODO unify both based on the accept header
pub fn endpoint_auth<E: Endpoint + 'static>(e: E) -> impl Endpoint<Output = E::Output> {
    e.around(|ep, req| async move {
        _inner_auth(ep, req)
            .await?
            .map_err(|_req| poem::Error::from_status(StatusCode::UNAUTHORIZED))
    })
}

pub fn page_auth<E: Endpoint + 'static>(e: E) -> impl Endpoint {
    e.around(|ep, req| async move {
        // A public target is served on its own host without a sign-in.
        // `_inner_auth` (the sign-in and its step-up) does not run then.
        let (req, public_ctx) = crate::public_target::admit(req).await?;
        if let Some(ctx) = public_ctx {
            return Ok(ep.data(ctx).call(req).await?.into_response());
        }
        match _inner_auth(ep, req).await? {
            Ok(output) => Ok(output.into_response()),
            Err(req) => {
                // With `http.unauthenticated_message` set, a browser gets that
                // message instead of any login redirect; API and websocket
                // requests fall through to their 401.
                let message = match req.data::<UnauthenticatedRequestContext>() {
                    Some(ctx) => ctx
                        .services()
                        .config
                        .lock()
                        .await
                        .store
                        .http
                        .unauthenticated_message
                        .clone(),
                    None => None,
                };
                if let Some(resp) = unauthenticated_page(&req, message.as_deref()) {
                    return Ok(resp);
                }
                // Unauthenticated navigation. If the operator has opted into
                // single-provider SSO auto-redirect, jump straight to the IdP
                // authorize URL (preserving the original path) instead of
                // showing the gateway login page. Otherwise fall through to the
                // gateway redirect / 401 unchanged.
                if let Some(resp) = try_auto_sso_redirect(&req).await? {
                    return Ok(resp);
                }
                Ok(login_redirect(&req).await)
            }
        }
    })
}

/// Pure decision for the single-provider SSO auto-redirect. Side-effect free
/// so every branch can be unit-tested without a `Services` fixture.
///
/// True iff the feature is enabled, exactly one SSO provider is configured,
/// the request is a top-level browser navigation, the break-glass
/// `?login=password` bypass is absent, and the target is not a Warpgate
/// management path.
pub(crate) const fn should_auto_sso_redirect(
    sso_auto_redirect_enabled: bool,
    sso_provider_count: usize,
    is_navigation: bool,
    has_password_bypass: bool,
    is_management_path: bool,
    has_login_error: bool,
) -> bool {
    sso_auto_redirect_enabled
        && sso_provider_count == 1
        && is_navigation
        && !has_password_bypass
        && !is_management_path
        && !has_login_error
}

/// Break-glass: a `?login=password` query param bypasses the auto-redirect so
/// an operator can always reach the password login form.
fn request_has_password_bypass(req: &Request) -> bool {
    req.uri().query().is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == "login" && v == "password")
    })
}

/// A failed SSO return sends the browser back to its `next` with a
/// `login_error` code. Starting SSO again from there would loop
/// (ERR_TOO_MANY_REDIRECTS) and hide the error, so the auto-redirect stands
/// down and the login page shows it, as `Login.svelte` does.
pub(crate) fn request_has_login_error(req: &Request) -> bool {
    req.uri()
        .query()
        .is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(k, _)| k == "login_error"))
}

/// On the unauthenticated navigation path, consult the `sso_auto_redirect`
/// parameter and the configured SSO providers and, when appropriate, start an
/// SSO login and return a 302 to the IdP authorize URL. `Ok(None)` lets the
/// caller fall through to the gateway redirect / 401.
///
/// "Navigation" is [`is_navigation_request`], the test that decides whether the
/// gateway redirect is a 302 or a 401, so the auto-redirect fires on exactly
/// the requests that would otherwise be sent to the login page.
async fn try_auto_sso_redirect(req: &Request) -> poem::Result<Option<Response>> {
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;

    let is_navigation = is_navigation_request(req);
    let has_password_bypass = request_has_password_bypass(req);
    let is_management_path = warpgate_surface_path(req.uri().path()).is_some();
    let has_login_error = request_has_login_error(req);

    // Cheap gates first: no database read or config lock unless the request
    // could actually be redirected.
    if !is_navigation || has_password_bypass || is_management_path || has_login_error {
        return Ok(None);
    }

    // An unbound host serves no login page and no SSO return (a return URL on
    // it would 404): its navigations go to the control plane's login page
    // ([`login_redirect`]).
    if crate::middleware::is_unbound_host(ctx.0, req).await {
        return Ok(None);
    }

    let sso_auto_redirect_enabled = ctx
        .parameters()
        .await
        .map_err(InternalServerError)?
        .sso_auto_redirect;

    // Read the sole provider's name (if exactly one), then drop the config
    // lock before the start helper, which locks it again.
    let sole_provider = {
        let config = ctx.services().config.lock().await;
        let providers = &config.store.sso_providers;
        if should_auto_sso_redirect(
            sso_auto_redirect_enabled,
            providers.len(),
            is_navigation,
            has_password_bypass,
            is_management_path,
            has_login_error,
        ) {
            providers.first().map(|p| p.name.clone())
        } else {
            None
        }
    };

    let Some(provider_name) = sole_provider else {
        return Ok(None);
    };

    let session = <&Session>::from_request_without_body(req).await?;
    let next = next_after_login(req);

    match crate::api::sso_provider_detail::start_sso_and_get_auth_url(
        req,
        session,
        ctx.0,
        &provider_name,
        next,
        false,
    )
    .await?
    {
        crate::api::sso_provider_detail::StartSsoOutcome::Ok(url) => {
            Ok(Some(Redirect::temporary(url).into_response()))
        }
        // A ticket session may not start a sign-in: refused outright, never
        // handed on to the login page.
        crate::api::sso_provider_detail::StartSsoOutcome::TicketSession => Ok(Some(
            crate::api::sso_provider_detail::ticket_session_refusal().into_response(),
        )),
        // Provider vanished between the count check and the start (race), or
        // the request host is incompatible with the provider's return-URL
        // domain. Fall through to the login page rather than erroring.
        _ => Ok(None),
    }
}

pub fn redirect_navigations(
    req: &Request,
    location: String,
    fallback_status: StatusCode,
) -> Response {
    if !is_navigation_request(req) {
        return Response::builder().status(fallback_status).finish();
    }

    Redirect::temporary(location).into_response()
}

/// The request's path and query as the page to return to after a login,
/// without any `warpgate-ticket` parameter. A request that reaches the login
/// flow was not authenticated by its ticket, and `next` travels through the
/// browser's address bar and the login requests.
fn next_after_login(req: &Request) -> Option<String> {
    req.original_uri()
        .path_and_query()
        .map(|path| without_ticket_query_param(path.as_str()))
}

pub fn gateway_redirect(req: &Request) -> Response {
    gateway_redirect_with(req, false)
}

/// [`gateway_redirect`], optionally asking the login page for its password
/// form (`password_form`) with the same `login=password` it honours
/// everywhere else, so single-provider auto-SSO does not start there. It only
/// changes which form shows; `next` is built as ever.
pub(crate) fn gateway_redirect_with(req: &Request, password_form: bool) -> Response {
    let path = next_after_login(req).unwrap_or_default();

    redirect_navigations(
        req,
        gateway_login_location(&path, password_form),
        StatusCode::UNAUTHORIZED,
    )
}

/// The gateway login page's address, to return to `path` after the sign-in,
/// with the break-glass `login=password` when `password_form`.
fn gateway_login_location(path: &str, password_form: bool) -> String {
    let mut location = format!(
        "/@warpgate#/login?next={}",
        utf8_percent_encode(path, NON_ALPHANUMERIC),
    );
    if password_form {
        location.push_str("&login=password");
    }
    location
}

/// Where an unauthenticated navigation goes to sign in. A host bound to an
/// HTTP target serves no login page (`is_served_on_bound_host`) and honours no
/// control-plane session, so there the browser starts a handoff
/// ([`handoff_redirect`]), which signs it in on the control-plane host if it
/// is not already. An unknown app name ([`crate::app_names`]) does the same,
/// so that it does not show itself; elsewhere it is [`gateway_redirect`]. If
/// the host's binding cannot be resolved, no control-plane host is configured, or the request
/// is not an HTTPS navigation, it gets a plain 401. A host under the cookie's
/// base host that is neither the control plane nor bound to a target
/// (`is_unbound_host`) serves no login page: a GET navigation there goes to the
/// control-plane host's login page ([`unbound_host_login_redirect`]); any other
/// request on it is answered as on the other hosts.
pub(crate) async fn login_redirect(req: &Request) -> Response {
    match gateway_pages_for(req).await {
        GatewayPages::Here => match unbound_host_login_redirect(req).await {
            Some(response) => response,
            None => gateway_redirect(req),
        },
        GatewayPages::ControlPlane {
            control_plane,
            binding,
            opened_for,
        } => match handoff_redirect(req, &control_plane, opened_for, &binding).await {
            Some(response) => response,
            None => StatusCode::UNAUTHORIZED.into_response(),
        },
        GatewayPages::Unavailable => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// A host under the cookie's base host that is not bound to a target serves
/// none of Warpgate's pages (`ManagementScopeMiddleware` answers 404), so a
/// relative login address would dead-end there. An unauthenticated GET
/// navigation on one goes to the control-plane host's own login page,
/// without a `next`: a session is host-only and does not carry back. The address is built from configuration only, never from the
/// request's host. `None` leaves the usual answer: any other request, any
/// other host, or no control-plane host configured.
async fn unbound_host_login_redirect(req: &Request) -> Option<Response> {
    if req.method() != Method::GET || !is_navigation_request(req) {
        return None;
    }
    let ctx = req.data::<UnauthenticatedRequestContext>()?;
    if !crate::middleware::is_unbound_host(ctx, req).await {
        return None;
    }
    let control_plane = {
        let config = ctx.services().config.lock().await;
        construct_control_plane_url(&config).await.ok()?
    };
    let origin = control_plane.origin().ascii_serialization();
    Some(Redirect::temporary(format!("{origin}/@warpgate#/login")).into_response())
}

/// Where a navigation on this request's host finds Warpgate's own pages
/// (login, MFA enrolment).
pub(crate) enum GatewayPages {
    /// On this host, at `/@warpgate`.
    Here,
    /// The host is bound to an HTTP target (its stored `external_host` is
    /// `binding`) and serves none of them: they are on the control-plane
    /// host, whose origin is built from configuration only. An unknown app
    /// name ([`crate::app_names`]) is answered alike; there `binding` is that
    /// name.
    ControlPlane {
        control_plane: url::Url,
        binding: String,
        opened_for: OpenedFor,
    },
    /// The host is, or may be, bound, and there is nowhere to send the
    /// browser: the lookup failed or no control-plane host is configured.
    Unavailable,
}

pub(crate) async fn gateway_pages_for(req: &Request) -> GatewayPages {
    let Some(ctx) = req.data::<UnauthenticatedRequestContext>() else {
        return GatewayPages::Here;
    };
    let (opened_for, binding) = match target_bound_to_request_host(ctx, req).await {
        Ok(None) => match request_app_name(ctx, req).await {
            Some(name) => (OpenedFor::UnknownName, Some(name)),
            None => return GatewayPages::Here,
        },
        Ok(Some(target)) => (OpenedFor::Target(target.id), host_binding(&target.options)),
        Err(error) => {
            tracing::warn!(%error, "Could not resolve the request host to a target; not redirecting to Warpgate's pages");
            return GatewayPages::Unavailable;
        }
    };
    let control_plane = {
        let config = ctx.services().config.lock().await;
        construct_control_plane_url(&config).await
    };
    match (control_plane, binding) {
        (Ok(control_plane), Some(binding)) => GatewayPages::ControlPlane {
            control_plane,
            binding,
            opened_for,
        },
        _ => {
            if opened_for != OpenedFor::UnknownName {
                tracing::warn!(
                    ?opened_for,
                    "No control-plane host is configured to send a browser on a bound host to"
                );
            }
            GatewayPages::Unavailable
        }
    }
}

/// Starts a handoff for an unauthenticated navigation on the host `binding`
/// (`crate::handoff`): records it, gives the browser the nonce cookie, and
/// sends it to the control plane's handoff start. The page to return to is
/// this request's path on this host. `None` for a request that is not a
/// navigation, not over HTTPS (the nonce cookie is a `__Host-` cookie), or
/// when the handoff cannot be recorded. A source address past its rate limit,
/// or a full handoff store, gets a plain refusal and records nothing.
async fn handoff_redirect(
    req: &Request,
    control_plane: &url::Url,
    opened_for: OpenedFor,
    binding: &str,
) -> Option<Response> {
    if !is_https_navigation(req) {
        return None;
    }
    let next = next_after_login(req).filter(|next| next.starts_with('/'))?;
    open_handoff(req, control_plane, opened_for, binding, &next, false).await
}

/// Whether `req` is a top-level navigation over HTTPS, as a handoff needs:
/// its nonce cookie is a `__Host-` cookie. Never on a plain-HTTP loopback
/// listener.
pub fn is_https_navigation(req: &Request) -> bool {
    !crate::handoff::on_plain_http_listener(req)
        && req
            .data::<UnauthenticatedRequestContext>()
            .is_some_and(|ctx| ctx.trusted_proto(req) == http::uri::Scheme::HTTPS)
        && is_navigation_request(req)
}

/// Opens a handoff on the host `binding`, to come back to `next` (a path on
/// that host), and answers with the nonce cookie and the redirect to the
/// control plane's handoff start. Shared by [`handoff_redirect`] and the
/// handoff's begin route (`crate::handoff::begin_endpoint`); it changes no session. `None` when
/// the handoff cannot be recorded; a source address past its rate limit, or
/// a full handoff store, gets a plain refusal and records nothing.
///
/// With `password_form` the redirect carries `login=password` to the handoff
/// start, which passes it on to the login page it may send the browser to, so
/// the password form shows there. It is kept out of the handoff record: it
/// only changes which form shows.
pub async fn open_handoff(
    req: &Request,
    control_plane: &url::Url,
    opened_for: OpenedFor,
    binding: &str,
    next: &str,
    password_form: bool,
) -> Option<Response> {
    let ctx = req.data::<UnauthenticatedRequestContext>()?;
    if !crate::handoff::within_rate_limit(req, ctx.services(), crate::handoff::Step::Open).await {
        return Some(crate::handoff::rate_limited());
    }
    if opened_for == OpenedFor::UnknownName {
        count_opening(binding);
    }
    let opened = crate::handoff::open(
        &ctx.services().db,
        opened_for,
        binding,
        next,
        OffsetDateTime::now_utc(),
    )
    .await
    .inspect_err(|error| tracing::error!(%error, "Could not record a target-host handoff"))
    .ok()?;
    let Some(opened) = opened else {
        return Some(crate::handoff::busy());
    };
    let mut location = control_plane.clone();
    location.set_path(&format!("/@warpgate{}", crate::handoff::START_PATH));
    location.set_query(None);
    location
        .query_pairs_mut()
        .append_pair(crate::handoff::HANDOFF_CHALLENGE_PARAM, &opened.challenge);
    if password_form {
        location.query_pairs_mut().append_pair(
            crate::handoff::LOGIN_PARAM,
            crate::handoff::LOGIN_PASSWORD_VALUE,
        );
    }
    let nonce_cookie = format!(
        "{HANDOFF_COOKIE_NAME}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        opened.nonce,
        crate::handoff::OPEN_LIFETIME.as_secs()
    );
    Some(
        Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(http::header::LOCATION, location.as_str())
            .header(http::header::SET_COOKIE, nonce_cookie)
            .header(http::header::REFERRER_POLICY, "no-referrer")
            .header(http::header::CACHE_CONTROL, "no-store")
            .finish(),
    )
}

/// `path` on the host a target is bound to, as an absolute URL with the
/// control plane's scheme: the binding's origin (only its host and port
/// count) followed by `path`. A `path` that does not start with `/` could
/// run on into the authority and is refused.
pub(crate) fn bound_host_return_url(scheme: &str, binding: &str, path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let origin = url::Url::parse(&format!("{scheme}://{binding}"))
        .ok()?
        .origin()
        .ascii_serialization();
    Some(
        url::Url::parse(&format!("{origin}{path}"))
            .ok()?
            .to_string(),
    )
}

/// The origin to put before a `/@warpgate…` address sent to a browser on
/// this request's host: empty (site-relative) where this host serves
/// Warpgate's pages, the control-plane origin where it is bound to an HTTP
/// target ([`gateway_pages_for`]). When there is nowhere else to send it,
/// it stays site-relative.
pub(crate) async fn gateway_pages_origin(req: &Request) -> String {
    match gateway_pages_for(req).await {
        GatewayPages::ControlPlane { control_plane, .. } => {
            control_plane.origin().ascii_serialization()
        }
        GatewayPages::Here | GatewayPages::Unavailable => String::new(),
    }
}

pub async fn get_or_create_auth_state_for_request(
    req: &Request,
    username: &str,
    ctx: &UnauthenticatedRequestContext,
    rate_limit_credential_type: Option<&str>,
) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
    let client_ip = get_client_ip_addr(req, ctx.services()).await;

    if let Some(state) = get_auth_state_for_request(req, ctx).await? {
        // The state goes on only for the account `username` stands for now.
        let user = ctx
            .services()
            .config_provider
            .resolve_user(username)
            .await?;
        let reusable = {
            let state = state.lock().await;
            // A terminally rejected attempt can never accept another
            // credential, so a retry must start a fresh one.
            user.is_some_and(|user| AuthStateUserInfo::from(&user) == *state.user_info())
                && !matches!(state.verify(), AuthResult::Rejected)
        };
        if reusable {
            return Ok(state);
        }
    }

    // Pass the browser session id so the auth state is keyed by it: a web
    // approval landing on another node resolves the owner from the session's
    // `node_id` in the DB (see `api::auth::auth_state_owner`).
    let session_id = session_id_for_login(req, ctx).await?;

    let state = ctx
        .services()
        .create_auth_state(
            &session_id,
            username,
            crate::common::PROTOCOL_NAME,
            "",
            &[
                CredentialKind::Password,
                CredentialKind::Sso,
                CredentialKind::Totp,
            ],
            client_ip,
            rate_limit_credential_type,
        )
        .await?;

    Ok(state)
}

/// The login attempt in progress on this browser session, if any. Auth states
/// are keyed by session id, so the session itself is the lookup key and there is
/// nothing to keep in sync.
pub async fn get_auth_state_for_request(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
) -> Result<Option<Arc<Mutex<AuthState>>>, WarpgateError> {
    let session = <&Session>::from_request_without_body(req)
        .await
        .context("Session not in request")?;

    // The user session a target-host session names is the control plane's: a
    // sign-in under way there is not this browser session's.
    if is_target_host_session(session) {
        return Ok(None);
    }

    let Some(session_id) = session.get_session_id() else {
        return Ok(None);
    };

    Ok(ctx
        .services()
        .auth_state_store
        .lock()
        .await
        .get(&session_id))
}

/// The Warpgate session id of this browser session, registering one if
/// needed, for the login entry points (SSO start, SSO return, password and OTP
/// submission) — its only callers. A cookie whose session is refused as stale
/// is replaced by a fresh, unauthenticated session instead of failing the
/// request: see [`SessionStore::handle_for_login`] for why and for the security
/// invariant it keeps.
pub async fn session_id_for_login(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
) -> Result<UserSessionId, WarpgateError> {
    let session_middleware = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req)
        .await
        .context("SessionStore not in request")?;

    let server_handle = session_middleware
        .lock()
        .await
        .handle_for_login(req, ctx)
        .await
        .context("creating session handle")?;

    Ok(server_handle.lock().await.user_session_id())
}

/// Whether the browser session is authorized by a ticket. Such a session may
/// not sign in: [`authorize_session`], the SSO start and the SSO return each
/// refuse it with 403.
pub(crate) fn is_ticket_session(session: &Session) -> bool {
    matches!(
        session.get_auth(),
        Some(SessionAuthorization::Ticket { .. })
    )
}

pub async fn authorize_session(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    user_info: AuthStateUserInfo,
) -> Result<(), WarpgateError> {
    let session_middleware = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req)
        .await
        .context("SessionStore not in request")?;
    let session = <&Session>::from_request_without_body(req)
        .await
        .context("Session not in request")?;

    // A ticket session never becomes a user session, by any sign-in: the
    // ticket's target restriction would be lost with it. Checked before
    // anything is written. The SSO start and return refuse it on their own too.
    if is_ticket_session(session) {
        warn!("Sign-in refused: the browser session is authorized by a ticket");
        return Err(WarpgateError::TicketSessionSignIn);
    }

    // Who the session was signed in as, and under which user session, before
    // this sign-in: the same user again on the same user session is a step-up
    // and keeps the session's sign-in time (and so its end).
    let signed_in_before = (
        session.get_auth().and_then(|auth| match auth {
            SessionAuthorization::User { user_id, .. } => Some(user_id),
            SessionAuthorization::Ticket { .. } => None,
        }),
        session.get_session_id(),
    );

    let mut server_handle = session_middleware
        .lock()
        .await
        .handle_for_request(req, ctx)
        .await
        .context("resolving session handle")?;

    // Judged from the address of the request that completes the sign-in, as
    // every later request of the session is.
    let client_ip = get_client_ip_addr(req, ctx.services()).await;

    // session user cannot be switched, so a second attempt should kill
    // thi session and init a new one
    let attributed = server_handle
        .lock()
        .await
        .set_user_info_from(user_info.clone(), client_ip)
        .await;
    match attributed {
        Ok(()) => {}
        Err(WarpgateError::UserSessionAlreadyAttributed) => {
            discard_login_session(req, session_middleware.0, session, ctx, &server_handle).await?;
            server_handle = session_middleware
                .lock()
                .await
                .handle_for_request(req, ctx)
                .await
                .context("registering replacement session")?;
            let attributed = server_handle
                .lock()
                .await
                .set_user_info_from(user_info.clone(), client_ip)
                .await;
            if let Err(error) = attributed {
                if matches!(error, WarpgateError::UserNoLongerAdmitted) {
                    discard_login_session(req, session_middleware.0, session, ctx, &server_handle)
                        .await?;
                }
                return Err(error);
            }
        }
        // Refused where it completes: the attempt's session ends, and the
        // browser starts over on a fresh one.
        Err(error @ WarpgateError::UserNoLongerAdmitted) => {
            discard_login_session(req, session_middleware.0, session, ctx, &server_handle).await?;
            return Err(error);
        }
        Err(error) => return Err(error),
    }

    if let Some(rotation) = SessionRotation::for_request(req).await? {
        rotation.apply(session).await?;
    }

    if signed_in_before != (Some(user_info.id), session.get_session_id()) {
        // A new sign-in: the session's fixed lifetime starts again.
        crate::session_storage::forget_signed_in(session);
    }
    session.set_auth(SessionAuthorization::User {
        user_id: user_info.id,
        username: user_info.username,
    });
    warpgate_common_http::auth::stamp_session_auth_time(session);

    Ok(())
}

/// Ends the user session behind this browser session, and what was opened from
/// it, on every node, and clears the browser session, so the next request
/// starts on a fresh one. As in [`force_step_up`], what this request goes on
/// to write is still stored, and after an error nothing is cleared.
async fn discard_login_session(
    req: &Request,
    store: &Arc<Mutex<SessionStore>>,
    session: &Session,
    ctx: &UnauthenticatedRequestContext,
    server_handle: &Arc<Mutex<WarpgateServerHandle>>,
) -> Result<(), WarpgateError> {
    let id = server_handle.lock().await.user_session_id();
    let keep = <&CookieJar>::from_request_without_body(req)
        .await
        .ok()
        .and_then(storage_session_id);
    // Before anything is cleared, as in `force_step_up`.
    crate::api::common::end_login_everywhere(session, keep.as_deref(), store, ctx.services())
        .await?;
    // The caller still holds the handle, which would keep it in this node's map.
    State::remove_session(&ctx.services().state, id).await;
    session.clear();
    Ok(())
}

/// Authorization for a request from an authenticated cluster peer. The proxying
/// node forwards the acting user's id in `x-warpgate-cluster-identity` (see
/// `cluster_proxy::proxy_or_serve`), so the request runs here as that user.
/// `x-warpgate-cluster-identity-token` marks that user as token-authenticated.
/// Without the identity header the peer acts as a bare cluster peer. An id that no
/// longer resolves to a user fails closed (unauthenticated).
async fn cluster_request_authorization(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> poem::Result<Option<RequestAuthorization>> {
    let Some(header) = req.headers().get(&X_WARPGATE_CLUSTER_IDENTITY) else {
        return Ok(Some(RequestAuthorization::ClusterPeer));
    };
    let Some(user_id) = header.to_str().ok().and_then(|s| s.parse::<Uuid>().ok()) else {
        return Ok(None);
    };
    Ok(User::Entity::find_by_id(warpgate_common::UserId(user_id))
        .one(&ctx.services().db)
        .await
        .map_err(poem::error::InternalServerError)?
        .map(|user| {
            if req
                .headers()
                .contains_key(&X_WARPGATE_CLUSTER_IDENTITY_TOKEN)
            {
                RequestAuthorization::UserToken {
                    user_id: user.id,
                    username: user.username,
                }
            } else {
                RequestAuthorization::Session(SessionAuthorization::User {
                    user_id: user.id,
                    username: user.username,
                })
            }
        }))
}

/// Resolves an API token to its user, applying the same account-status checks a
/// login goes through. `None` for an unknown token or for a user who may not
/// authenticate right now — the caller can't tell the two apart, by design.
async fn user_for_api_token(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    token: &str,
) -> Result<Option<warpgate_common::User>, WarpgateError> {
    let services = ctx.services();
    let remote_ip = get_client_ip_addr(req, services).await;

    // Checked ahead of the lookup so a blocked caller can't use this as a
    // token-existence oracle.
    if let Some(ip) = remote_ip
        && services
            .login_protection
            .check_ip_blocked(&ip)
            .await?
            .is_some()
    {
        tracing::warn!("API token presented from a blocked IP: {ip}");
        return Ok(None);
    }

    let Some(token) = services.config_provider.validate_api_token(token).await? else {
        return Ok(None);
    };
    let user = token.user;

    if !vet_credential_bearer(&services.login_protection, &user, remote_ip).await? {
        return Ok(None);
    }

    Ok(Some(user))
}

pub async fn inject_request_authorization<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Response> {
    // Reinject a per-request copy so the parameter cache is request-scoped
    // rather than shared with the startup singleton.
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
        .await?
        .for_request();
    let session = <&Session>::from_request_without_body(&req).await?;
    let is_cluster_peer = is_cluster_peer_request(&req);

    let mut session_auth = session.get_auth();
    // A control-plane sign-in never counts on a host bound to a target, nor on
    // an app's name nothing is bound to, and a
    // target-host session counts only for its own target on its own host
    // (`BoundSessionAuthorization::counts_on`). If the host cannot be
    // resolved, neither counts.
    let bound_auth = session.get_bound_auth();
    let signed_in = matches!(session_auth, Some(SessionAuthorization::User { .. }));
    let mut bound_session_counts = false;
    if (signed_in || bound_auth.is_some()) && !is_cluster_peer {
        let host_target = target_bound_to_request_host(&ctx, &req).await;
        if let Err(error) = &host_target {
            tracing::warn!(%error, "Could not resolve the request host to a target; ignoring the session");
        }
        if signed_in
            && (!matches!(host_target, Ok(None)) || request_app_name(&ctx, &req).await.is_some())
        {
            tracing::debug!("Control-plane session ignored on a target's host");
            session_auth = None;
        }
        if let (None, Some(bound)) = (&session_auth, &bound_auth) {
            let target = host_target.ok().flatten();
            let binding = target.as_ref().and_then(|t| host_binding(&t.options));
            let here = target
                .as_ref()
                .zip(binding.as_deref())
                .map(|(t, b)| (t.id, b));
            if bound.counts_on(here, req.method(), req.uri().path()) {
                // A later SSO sign-in of the same user session (a step-up)
                // ends every target-host session carrying an earlier one, on
                // its next request: it is purged, so it never counts again,
                // and the browser starts a new handoff, which carries the
                // later sign-in. A sign-out of the whole sign-in is let
                // through: it only ends what the session still shares.
                let superseded = if is_sign_out_route(req.method(), req.uri().path()) {
                    Ok(false)
                } else {
                    crate::step_up::is_superseded(session, &ctx.services().db).await
                };
                match superseded {
                    Ok(false) => {
                        session_auth = Some(bound.as_session_authorization());
                        bound_session_counts = true;
                    }
                    Ok(true) => {
                        tracing::info!(
                            username = %bound.username,
                            "Target-host session ended: its user session has signed in again since"
                        );
                        session.purge();
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Could not check the target-host session's sign-in; ignoring the session");
                    }
                }
            } else {
                tracing::debug!("Target-host session ignored outside its own target and host");
            }
        }
    }
    // On a host bound to an HTTP target, outside the login flow, neither the
    // session nor a token counts (see `credentials_refused_on_bound_host`).
    // Looked up only for a request that carries either.
    let refused_on_bound_host = (session_auth.is_some()
        || req.headers().contains_key(&X_WARPGATE_TOKEN))
        && credentials_refused_on_bound_host(&ctx, &req).await;
    // A forwarded request's Host is the cluster SNI name by construction, so the
    // origin check below would reject - and clear - a session that is fine.
    if session_auth.is_some() && !is_cluster_peer && !bound_session_counts {
        // Host binding only means something when `external_host` pins an
        // origin. Without it the external URL is derived from Host header
        let (base_host, control_plane_host, accepted) = {
            let config = ctx.services().config.lock().await;
            let base_host = session_cookie_base_host(&config).await;
            let accepted = accepted_origins(&req, &config).await;
            (base_host, config.control_plane_host(), accepted)
        };
        let request_host = ctx.trusted_hostname(&req);
        // Only a ticket session can be admitted by a binding, and only on the
        // host bound to the ticket's own target. Looked up only when the
        // base-host rules do not already admit the session; any failure
        // leaves it refused.
        let ticket_bound_host = match (&session_auth, &base_host) {
            (Some(SessionAuthorization::Ticket { target_id, .. }), Some(base_host))
                if !session_host_is_authorized(request_host.as_deref(), base_host, None) =>
            {
                let services = ctx.services();
                match services.config_provider.get_target_by_id(*target_id).await {
                    Ok(Some(target)) => {
                        let host_header = ctx.trusted_host_header(&req);
                        ticket_session_bound_host(services, &target, host_header.as_deref()).await
                    }
                    Ok(None) => None,
                    Err(error) => {
                        tracing::warn!(%error, "Could not load the ticket's target");
                        None
                    }
                }
            }
            _ => None,
        };
        if let Some(base_host) = &base_host
            && !session_host_is_authorized(
                request_host.as_deref(),
                base_host,
                ticket_bound_host.as_deref(),
            )
        {
            tracing::warn!(
                "Session cookie rejected: request host {:?} is not authorized (base host: '{}'). Clearing session.",
                request_host,
                base_host
            );
            session.clear();
            session_auth = None;
        } else if refused_on_bound_host {
            tracing::debug!(
                "Session cookie ignored for {} {} on host {request_host:?}, which is bound to a target",
                req.method(),
                redacted_path(req.uri().path()),
            );
            session_auth = None;
        } else if control_plane_host
            .as_deref()
            .is_some_and(|control_plane_host| {
                is_session_restricted_on_host(request_host.as_deref(), control_plane_host)
            })
            && warpgate_surface_path(req.uri().path()).is_some()
            && !is_session_bootstrap_path(req.method(), req.uri().path())
        {
            tracing::debug!(
                "Session cookie ignored for {} {} on non-control-plane host {request_host:?}",
                req.method(),
                redacted_path(req.uri().path()),
            );
            session_auth = None;
        } else if is_cross_origin_api_request(&req, request_host.as_deref(), &accepted) {
            tracing::warn!(
                "Session cookie ignored for cross-origin {} {}",
                req.method(),
                redacted_path(req.uri().path())
            );
            session_auth = None;
        }
    }

    let auth = if let Some(auth) = session_auth {
        Some(RequestAuthorization::Session(auth))
    } else if is_cluster_peer {
        cluster_request_authorization(&ctx, &req).await?
    } else if refused_on_bound_host {
        None
    } else if let Some(token_from_header) = req.headers().get(&X_WARPGATE_TOKEN) {
        let token_from_header = token_from_header
            .to_str()
            .map_err(poem::error::BadRequest)?;
        if (*ctx.services().admin_token)
            .as_ref()
            .is_some_and(|admin_token| {
                // Use constant time comparison to prevent timing attacks
                admin_token
                    .expose_secret()
                    .as_bytes()
                    .ct_eq(token_from_header.as_bytes())
                    .into()
            })
        {
            Some(RequestAuthorization::AdminToken)
        } else if let Some(user) = user_for_api_token(&req, &ctx, token_from_header).await? {
            let endpoint = format!("{} {}", req.method(), redacted_path(req.uri().path()));
            let allowed = ctx
                .services()
                .config
                .lock()
                .await
                .store
                .http
                .user_api_token_allowed_endpoints
                .as_ref()
                .is_none_or(|list| {
                    list.iter().any(|e| {
                        endpoint_pattern_matches(e, req.method().as_str(), req.uri().path())
                    })
                });
            if !allowed {
                tracing::warn!(
                    session_username = %user.username,
                    "API token denied for {endpoint}: not in http.user_api_token_allowed_endpoints"
                );
                return Err(poem::Error::from_status(StatusCode::FORBIDDEN));
            }
            Some(RequestAuthorization::UserToken {
                user_id: user.id,
                username: user.username,
            })
        } else {
            None
        }
    } else {
        None
    };

    if let Some(auth) = auth {
        // The only place the user enters the request's log span: before this
        // point the cookie may still be rejected
        let span = match &auth {
            RequestAuthorization::UserToken { username, .. } => {
                tracing::info_span!("API token", session_username = %username)
            }
            RequestAuthorization::Session(auth) => {
                tracing::info_span!("Session", session_username = %auth.username())
            }
            RequestAuthorization::AdminToken | RequestAuthorization::ClusterPeer => {
                tracing::Span::none()
            }
        };
        // build context and attach it instead of raw authorization
        let actx = ctx.to_authenticated(auth);
        if step_up_refuses(&actx, &req).await? {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        }
        assert_mfa_setup_gate(&actx, &req, session).await?;
        Ok(ep
            .data(actx)
            .data(ctx)
            .call(req)
            .instrument(span)
            .await?
            .into_response())
    } else {
        Ok(ep.data(ctx).call(req).await?.into_response())
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common_http::ext::is_navigation_request;

    use super::{
        SessionExt, StatusCode, gateway_redirect, host_is_subdomain_of_or_equal, is_ticket_session,
        request_has_login_error, request_has_password_bypass, should_auto_sso_redirect,
    };

    const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

    /// Only a session authorized by a ticket is a ticket session: a user
    /// session and one with no authorization at all are not.
    #[tokio::test]
    async fn only_a_ticket_authorization_makes_a_ticket_session() {
        use poem::session::{CookieConfig, MemoryStorage, ServerSession, Session};
        use poem::test::TestClient;
        use poem::{EndpointExt, Route, get, handler};
        use uuid::Uuid;
        use warpgate_common_http::SessionAuthorization;

        #[handler]
        fn kind(session: &Session, req: &poem::Request) -> String {
            match req.uri().query() {
                Some("user") => session.set_auth(SessionAuthorization::User {
                    user_id: warpgate_common::UserId(Uuid::from_u128(1)),
                    username: "alice".into(),
                }),
                Some("ticket") => session.set_auth(SessionAuthorization::Ticket {
                    user_id: warpgate_common::UserId(Uuid::from_u128(1)),
                    username: "alice".into(),
                    target_id: warpgate_common::TargetId(Uuid::from_u128(7)),
                    ticket_id: Some(Uuid::from_u128(8)),
                }),
                _ => {}
            }
            is_ticket_session(session).to_string()
        }

        let cli = TestClient::new(Route::new().at("/", get(kind)).with(ServerSession::new(
            CookieConfig::default(),
            MemoryStorage::new(),
        )));
        for (query, expected) in [("none", "false"), ("user", "false"), ("ticket", "true")] {
            cli.get(format!("/?{query}"))
                .send()
                .await
                .assert_text(expected)
                .await;
        }
    }

    /// The host the info API reports as `redirect_base_host`: the configured
    /// external host, without a port, and nothing when none is set.
    #[tokio::test]
    async fn session_cookie_base_host_is_the_external_host() {
        let config = |external_host: Option<&str>| warpgate_common::WarpgateConfig {
            store: warpgate_common::WarpgateConfigStore {
                external_host: external_host.map(str::to_owned),
                ..Default::default()
            },
        };
        assert_eq!(
            super::session_cookie_base_host(&config(Some("Warp.Example.com:8888"))).await,
            Some("warp.example.com".to_owned())
        );
        assert_eq!(
            super::session_cookie_base_host(&config(Some("warp.example.com"))).await,
            Some("warp.example.com".to_owned())
        );
        assert_eq!(super::session_cookie_base_host(&config(None)).await, None);
    }

    /// With one SSO provider returning to the request's own host and
    /// `sso_auto_redirect` on, an unbound host's navigation is not sent to
    /// the identity provider (its return would 404 there): the auto-redirect
    /// stands down so [`super::login_redirect`] sends it to the control
    /// plane's login page. The same request on the control-plane host does
    /// go on to start SSO (here it stops at the missing session extension).
    #[tokio::test]
    async fn auto_sso_stands_down_on_an_unbound_host() {
        use poem::{Endpoint, EndpointExt};
        use sea_orm::EntityTrait;
        use sea_orm::sea_query::Expr;
        use warpgate_common_http::auth::UnauthenticatedRequestContext;
        use warpgate_db_entities::Parameters;

        let db = crate::test_db::memory_db().await;
        Parameters::Entity::update_many()
            .col_expr(Parameters::Column::SsoAutoRedirect, Expr::value(true))
            .exec(&db)
            .await
            .unwrap();
        let services = crate::test_db::services(db.clone()).await;
        {
            let mut config = services.config.lock().await;
            config.store.external_host = Some("warpgate.example.test".into());
            config.store.sso_providers = vec![
                serde_json::from_value(serde_json::json!({
                    "name": "corp-idp",
                    "provider": {
                        "type": "custom",
                        "client_id": "client",
                        "client_secret": "unused",
                        "issuer_url": "http://127.0.0.1:1",
                        "scopes": [],
                        "role_mappings": null,
                        "admin_role_mappings": null,
                        "roles_claim": null,
                        "admin_roles_claim": null,
                    },
                    "return_domain_whitelist": null,
                    "return_url_domain": "host_header",
                }))
                .unwrap(),
            ];
        }
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let request = |host: &str| {
            let mut req = poem::Request::builder()
                .uri_str("/app")
                .header("host", host)
                .header("accept", BROWSER_ACCEPT)
                .header("sec-fetch-mode", "navigate")
                .finish();
            req.extensions_mut().insert(ctx.clone());
            req
        };

        let unbound = super::try_auto_sso_redirect(&request("console.warpgate.example.test")).await;
        assert!(matches!(unbound, Ok(None)));
        // Positive control: not stopped before the SSO start. That start reads
        // the session, so it runs behind the session middleware; the
        // unreachable issuer then makes it fail rather than redirect.
        let app = poem::endpoint::make(|req: poem::Request| async move {
            match super::try_auto_sso_redirect(&req).await {
                Ok(None) => "stood down",
                Ok(Some(_)) => "redirected",
                Err(_) => "failed",
            }
        })
        .with(poem::session::ServerSession::new(
            poem::session::CookieConfig::default(),
            poem::session::MemoryStorage::new(),
        ));
        let outcome = app
            .get_response(request("warpgate.example.test"))
            .await
            .into_body()
            .into_string()
            .await
            .unwrap();
        assert_ne!(outcome, "stood down");
    }

    /// The page to return to after signing in on the control plane is on the
    /// bound host whatever the requested path; a path that could run on into
    /// the authority is refused.
    #[test]
    fn bound_host_return_url_stays_on_the_bound_host() {
        use super::bound_host_return_url;

        assert_eq!(
            bound_host_return_url("https", "vm.example.test:8443", "/app?a=1#x").as_deref(),
            Some("https://vm.example.test:8443/app?a=1#x")
        );
        assert_eq!(
            bound_host_return_url("http", "vm.example.test", "/").as_deref(),
            Some("http://vm.example.test/")
        );
        // Attacker-chosen paths stay paths on the bound host.
        for path in [
            "//evil.example/x",
            "/\\evil.example/x",
            "/@evil.example",
            "/%2F%2Fevil.example",
            "/..//evil.example",
        ] {
            let next = bound_host_return_url("https", "vm.example.test:8443", path).unwrap();
            let next = url::Url::parse(&next).unwrap();
            assert_eq!(next.host_str(), Some("vm.example.test"), "{path}");
            assert_eq!(next.port(), Some(8443), "{path}");
        }
        // Anything not a path is refused: it would continue the host name.
        for path in [
            "",
            ".evil.example/x",
            "@evil.example",
            "https://evil.example/",
        ] {
            assert_eq!(
                bound_host_return_url("https", "vm.example.test", path),
                None,
                "{path:?}"
            );
        }
    }

    #[test]
    fn gateway_redirect_navigation_redirects_to_login() {
        for mode in [None, Some("navigate")] {
            let mut req = poem::Request::builder()
                .uri_str("/api/data")
                .header("accept", BROWSER_ACCEPT);
            if let Some(mode) = mode {
                req = req.header("sec-fetch-mode", mode);
            }
            let resp = gateway_redirect(&req.finish());
            assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            assert!(location.starts_with("/@warpgate#/login"));
        }
    }

    /// A request as the server builds it. poem's `RequestBuilder` leaves
    /// `original_uri` at `/` whatever the URI, and `gateway_redirect` reads
    /// `original_uri`.
    fn served_request(uri: &str, headers: &[(&str, &str)]) -> poem::Request {
        let mut builder = poem::http::Request::builder().uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (parts, ()) = builder.body(()).unwrap().into_parts();
        let req = poem::Request::from_parts(
            poem::RequestParts::from((
                parts,
                poem::web::LocalAddr::default(),
                poem::web::RemoteAddr::default(),
                poem::http::uri::Scheme::HTTP,
            )),
            poem::Body::empty(),
        );
        // Positive control: the address under test is the one the code reads.
        assert_eq!(req.original_uri().to_string(), uri);
        req
    }

    /// A ticket in the address of a request sent to the login page is not
    /// carried into the page to return to; the rest of the address is.
    #[test]
    fn gateway_redirect_leaves_a_ticket_out_of_next() {
        let req = served_request(
            "/app?a=1&warpgate-ticket=s3cr3t-ticket-value",
            &[("accept", BROWSER_ACCEPT), ("sec-fetch-mode", "navigate")],
        );
        let resp = gateway_redirect(&req);
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = resp
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert_eq!(location, "/@warpgate#/login?next=%2Fapp%3Fa%3D1");
    }

    #[test]
    fn auto_sso_redirect_happy_path() {
        // Enabled, exactly one provider, a navigation, no bypass, not a
        // management path → redirect.
        assert!(should_auto_sso_redirect(true, 1, true, false, false, false));
    }

    #[test]
    fn auto_sso_redirect_disabled_by_default() {
        // Feature off → never redirect regardless of other inputs.
        assert!(!should_auto_sso_redirect(
            false, 1, true, false, false, false
        ));
    }

    #[test]
    fn auto_sso_redirect_requires_exactly_one_provider() {
        // Zero providers → nothing to redirect to.
        assert!(!should_auto_sso_redirect(
            true, 0, true, false, false, false
        ));
        // Multiple providers → user must choose, keep the SPA.
        assert!(!should_auto_sso_redirect(
            true, 2, true, false, false, false
        ));
    }

    #[test]
    fn auto_sso_redirect_only_on_navigation() {
        // Non-navigation (fetch/XHR) must not be hijacked into a 302.
        assert!(!should_auto_sso_redirect(
            true, 1, false, false, false, false
        ));
    }

    #[test]
    fn auto_sso_redirect_break_glass_bypass() {
        // ?login=password forces the SPA login even when otherwise eligible.
        assert!(!should_auto_sso_redirect(true, 1, true, true, false, false));
    }

    #[test]
    fn auto_sso_redirect_skips_management_paths() {
        // Warpgate's own admin/gateway surfaces are never auto-redirected.
        assert!(!should_auto_sso_redirect(true, 1, true, false, true, false));
    }

    /// The auto-redirect's notion of a navigation is upstream's, the same one
    /// `gateway_redirect` uses: a browser page load (HTML accepted, and either
    /// no `sec-fetch-mode` or `navigate`) is one; a fetch, or a client that
    /// does not ask for HTML, is not, and gets the 401 instead.
    #[test]
    fn request_is_navigation_matches_gateway_redirect_heuristic() {
        for mode in [None, Some("navigate")] {
            let mut req = poem::Request::builder()
                .uri_str("/foo")
                .header("accept", BROWSER_ACCEPT);
            if let Some(mode) = mode {
                req = req.header("sec-fetch-mode", mode);
            }
            let req = req.finish();
            assert!(is_navigation_request(&req));
            assert_eq!(
                gateway_redirect(&req).status(),
                StatusCode::TEMPORARY_REDIRECT
            );
        }
        for mode in ["cors", "same-origin", "no-cors"] {
            let req = poem::Request::builder()
                .uri_str("/foo")
                .header("accept", BROWSER_ACCEPT)
                .header("sec-fetch-mode", mode)
                .finish();
            assert!(!is_navigation_request(&req));
            assert_eq!(gateway_redirect(&req).status(), StatusCode::UNAUTHORIZED);
        }
        // No HTML accepted (curl, API clients) → not a navigation.
        let req = poem::Request::builder().uri_str("/foo").finish();
        assert!(!is_navigation_request(&req));
        assert_eq!(gateway_redirect(&req).status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn auto_sso_redirect_stands_down_after_a_failed_return() {
        // A failed SSO return lands on `next?login_error=…`: redirecting
        // again would loop.
        assert!(!should_auto_sso_redirect(true, 1, true, false, false, true));
    }

    #[test]
    fn request_has_login_error_detects_query() {
        for uri in [
            "/foo?login_error=sso_failed",
            "/foo?next=%2Fbar&login_error=ip_blocked&retry_after=30",
            "/?login_error=",
        ] {
            let req = poem::Request::builder().uri_str(uri).finish();
            assert!(request_has_login_error(&req), "{uri}");
        }
        for uri in ["/foo", "/foo?login=password", "/foo?error=x"] {
            let req = poem::Request::builder().uri_str(uri).finish();
            assert!(!request_has_login_error(&req), "{uri}");
        }
    }

    #[test]
    fn request_has_password_bypass_detects_query() {
        let req = poem::Request::builder()
            .uri_str("/foo?login=password")
            .finish();
        assert!(request_has_password_bypass(&req));
        // Alongside other params.
        let req = poem::Request::builder()
            .uri_str("/foo?next=%2Fbar&login=password")
            .finish();
        assert!(request_has_password_bypass(&req));
        // Absent / different value.
        let req = poem::Request::builder().uri_str("/foo").finish();
        assert!(!request_has_password_bypass(&req));
        let req = poem::Request::builder().uri_str("/foo?login=sso").finish();
        assert!(!request_has_password_bypass(&req));
    }

    #[test]
    fn gateway_redirect_fetch_gets_401() {
        // https://github.com/warp-tech/warpgate/issues/1989
        let cases = [
            (None, None),
            (Some("*/*"), None),
            (Some("application/json"), Some("cors")),
            (Some(BROWSER_ACCEPT), Some("cors")),
            (Some(BROWSER_ACCEPT), Some("same-origin")),
            (Some(BROWSER_ACCEPT), Some("no-cors")),
        ];
        for (accept, mode) in cases {
            let mut req = poem::Request::builder().uri_str("/api/data");
            if let Some(accept) = accept {
                req = req.header("accept", accept);
            }
            if let Some(mode) = mode {
                req = req.header("sec-fetch-mode", mode);
            }
            let resp = gateway_redirect(&req.finish());
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{accept:?} {mode:?}"
            );
        }
    }

    #[test]
    fn session_host_check_fails_closed() {
        use super::session_host_is_authorized;

        assert!(session_host_is_authorized(
            Some("example.com"),
            "example.com",
            None
        ));
        assert!(session_host_is_authorized(
            Some("app.example.com"),
            "example.com",
            None
        ));
        assert!(session_host_is_authorized(
            Some("localhost"),
            "example.com",
            None
        ));
        assert!(!session_host_is_authorized(
            Some("evil-example.com"),
            "example.com",
            None
        ));
        assert!(session_host_is_authorized(
            Some("localhost"),
            "localhost",
            None
        ));
        // The localhost exception is for developing against a real deployment,
        // not a blanket pass when the deployment itself is localhost.
        assert!(!session_host_is_authorized(
            Some("127.0.0.5"),
            "localhost",
            None
        ));
        // A host that cannot be determined proves nothing.
        assert!(!session_host_is_authorized(None, "example.com", None));
    }

    #[test]
    fn session_host_check_admits_only_the_exact_bound_host() {
        use super::session_host_is_authorized as authorized;

        // The Mac set-up: the base host is loopback and a web target is
        // bound to `localhost`.
        assert!(authorized(
            Some("localhost"),
            "127.0.0.1",
            Some("localhost:3000")
        ));
        assert!(authorized(
            Some("LocalHost"),
            "127.0.0.1",
            Some("localhost")
        ));
        assert!(authorized(Some("[::1]"), "127.0.0.1", Some("[::1]:8080")));
        // The same hosts when no target is bound there.
        assert!(!authorized(Some("localhost"), "127.0.0.1", None));
        assert!(!authorized(Some("[::1]"), "127.0.0.1", None));
        // A binding authorizes its own hostname and nothing near it.
        assert!(!authorized(Some("[::1]"), "127.0.0.1", Some("localhost")));
        assert!(!authorized(
            Some("127.0.0.2"),
            "127.0.0.1",
            Some("localhost")
        ));
        assert!(!authorized(
            Some("sub.localhost"),
            "127.0.0.1",
            Some("localhost")
        ));
        assert!(!authorized(
            Some("localhost"),
            "127.0.0.1",
            Some("sub.localhost")
        ));
        assert!(!authorized(Some("localhost"), "127.0.0.1", Some("")));
        assert!(!authorized(Some(""), "127.0.0.1", Some("")));
        // No host is refused whatever is bound.
        assert!(!authorized(None, "127.0.0.1", Some("localhost")));
        // Base-host and subdomain behaviour is unchanged by a binding.
        assert!(authorized(
            Some("example.com"),
            "example.com",
            Some("other.test")
        ));
        assert!(authorized(
            Some("a.example.com"),
            "example.com",
            Some("other.test")
        ));
        assert!(!authorized(
            Some("evil-example.com"),
            "example.com",
            Some("other.test")
        ));
        assert!(!authorized(Some("other.test"), "example.com", None));
        assert!(authorized(
            Some("other.test"),
            "example.com",
            Some("other.test")
        ));
    }

    #[test]
    fn cross_origin_warpgate_requests() {
        use http::Method;

        use super::is_cross_origin_api_request;

        let check = |method: Method, path: &str, headers: &[(&str, &str)]| {
            let mut req = poem::Request::builder().method(method).uri_str(path);
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            let accepted = [url::Url::parse("https://example.com").unwrap().origin()];
            is_cross_origin_api_request(&req.finish(), Some("example.com"), &accepted)
        };
        let api = "/@warpgate/admin/api/sessions/x/close";
        let evil = [("origin", "https://evil.example")];

        assert!(check(Method::POST, api, &evil));
        assert!(check(Method::POST, "/_warpgate/api/x", &evil));
        assert!(check(Method::POST, api, &[("origin", "null")]));
        assert!(check(
            Method::POST,
            api,
            &[("sec-fetch-site", "cross-site")]
        ));
        assert!(check(
            Method::GET,
            "/@warpgate/api/x/stream",
            &[("upgrade", "websocket"), ("origin", "https://evil.example")]
        ));
        // Target pages on subdomains share the cookie but not the trust.
        assert!(check(
            Method::POST,
            api,
            &[
                ("origin", "https://app.example.com"),
                ("sec-fetch-site", "same-site")
            ]
        ));
        assert!(check(Method::POST, api, &[("sec-fetch-site", "same-site")]));
        assert!(check(
            Method::POST,
            api,
            &[("referer", "https://evil.example/page")]
        ));
        assert!(!check(
            Method::POST,
            api,
            &[("origin", "https://example.com")]
        ));
        // Ours, stricter than upstream: the full origin counts, so the same
        // host on another port or scheme is another origin. A proxy that
        // rewrites the port is covered by the configured external URL.
        assert!(check(
            Method::POST,
            api,
            &[
                ("origin", "https://Example.com:8443"),
                ("sec-fetch-site", "same-origin")
            ]
        ));
        assert!(check(
            Method::POST,
            api,
            &[("origin", "http://example.com")]
        ));
        assert!(!check(
            Method::POST,
            api,
            &[("origin", "https://example.com:443")]
        ));
        assert!(!check(
            Method::POST,
            api,
            &[("referer", "https://example.com/@warpgate")]
        ));
        // Non-browser clients send none of the headers.
        assert!(!check(Method::POST, api, &[]));
        // Navigations and reads are not state changes.
        assert!(!check(Method::GET, api, &evil));
        // Target traffic is the target's business.
        assert!(!check(Method::POST, "/some/form", &evil));
    }

    #[test]
    fn deeply_nested_blob_origin_is_cross_origin() {
        // `Url::origin` recursed through nested `blob:` URLs and overflowed
        // the stack before url 2.5.9 (RUSTSEC-2026-0592).
        let nested = format!("{}https://example.com", "blob:".repeat(100_000));
        let accepted = [url::Url::parse("https://example.com").unwrap().origin()];
        for header in ["origin", "referer"] {
            let req = poem::Request::builder()
                .method(http::Method::POST)
                .uri_str("/@warpgate/admin/api/sessions/x/close")
                .header(header, nested.as_str())
                .finish();
            assert!(super::is_cross_origin_request(
                &req,
                Some("example.com"),
                &accepted
            ));
        }
    }

    #[test]
    fn session_restricted_off_the_control_plane() {
        use super::is_session_restricted_on_host;

        assert!(!is_session_restricted_on_host(
            Some("example.com"),
            "example.com"
        ));
        assert!(!is_session_restricted_on_host(
            Some("EXAMPLE.com"),
            "example.com"
        ));
        assert!(is_session_restricted_on_host(
            Some("t.example.com"),
            "example.com"
        ));
        assert!(!is_session_restricted_on_host(
            Some("localhost"),
            "example.com"
        ));
        assert!(is_session_restricted_on_host(None, "example.com"));
    }

    #[test]
    fn test_host_is_subdomain_of_or_equal() {
        assert!(host_is_subdomain_of_or_equal("example.com", "example.com"));
        assert!(host_is_subdomain_of_or_equal(
            "foo.example.com",
            "example.com"
        ));
        assert!(host_is_subdomain_of_or_equal(
            "foo.example.com",
            ".example.com"
        ));
        assert!(!host_is_subdomain_of_or_equal(
            "evil-example.com",
            "example.com"
        ));
    }
}

#[cfg(test)]
mod ticket_sign_in_tests {
    //! A browser session opened with a ticket never becomes a user session:
    //! a sign-in that completes through `authorize_session` on it is refused
    //! with 403 before anything is written, and one that is not an SSO return
    //! never stamps the SSO clock.
    //!
    //! Any other sign-in is judged there by the user's current record:
    //! removed, or with allowed ranges that leave the request's address out,
    //! it is refused and leaves no live session behind.
    use poem::session::ServerSession;
    use poem::test::{TestClient, TestResponse};
    use poem::{Route, get, handler};
    use sea_orm::{
        ActiveModelTrait, ColumnTrait, DatabaseConnection, PaginatorTrait, QueryFilter, Set,
    };
    use warpgate_common::{TargetId, UserId};
    use warpgate_db_entities::{User, UserSession};

    use super::*;
    use crate::test_db::{insert_user, memory_db, services};

    const IP_HEADER: &str = "x-real-ip";
    const INSIDE: &str = "10.1.2.3";
    const OUTSIDE: &str = "192.0.2.1";

    /// Completes the sign-in of the user in the app's data, as the password,
    /// OTP and SSO steps do once their credentials are accepted.
    #[handler]
    async fn complete(
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        user: Data<&AuthStateUserInfo>,
    ) -> Response {
        // Answered as a response, as the login steps do: the session
        // middleware stores nothing of a request that ends in an error.
        if let Err(error) = authorize_session(req, ctx.0, user.0.clone()).await {
            return poem::Error::from(error).into_response();
        }
        session
            .get_auth()
            .map_or_else(|| "nobody".to_owned(), |auth| auth.username().to_owned())
            .into_response()
    }

    /// Leaves the browser session signed in as another user, as a cookie that
    /// is reused for a second sign-in is.
    #[handler]
    async fn as_bob(req: &Request, ctx: Data<&UnauthenticatedRequestContext>) -> poem::Result<()> {
        let bob = AuthStateUserInfo {
            id: UserId(Uuid::from_u128(9)),
            username: "bob".into(),
        };
        insert_user(&ctx.services().db, bob.id, &bob.username).await;
        authorize_session(req, ctx.0, bob).await?;
        Ok(())
    }

    /// Marks the browser session as opened with a ticket.
    #[handler]
    fn as_ticket(session: &Session, user: Data<&AuthStateUserInfo>) {
        session.set_auth(SessionAuthorization::Ticket {
            user_id: user.id,
            username: user.username.clone(),
            target_id: TargetId(Uuid::from_u128(7)),
            ticket_id: Some(Uuid::from_u128(8)),
        });
    }

    /// The browser session's authorization kind and whether it carries an
    /// SSO stamp.
    #[handler]
    fn state(session: &Session) -> String {
        let kind = match session.get_auth() {
            Some(SessionAuthorization::User { .. }) => "user",
            Some(SessionAuthorization::Ticket { .. }) => "ticket",
            None => "none",
        };
        format!("{kind} sso={}", session.get_last_sso_at().is_some())
    }

    /// Starts, or goes on with, a sign-in as `alice`: the account it is for.
    #[handler]
    async fn start(
        req: &Request,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<String> {
        let reused = get_or_create_auth_state_for_request(req, "alice", ctx.0, None).await?;
        let id = reused.lock().await.user_info().id;
        Ok(id.to_string())
    }

    async fn alice(db: &DatabaseConnection) -> AuthStateUserInfo {
        let id = UserId(Uuid::new_v4());
        insert_user(db, id, "alice").await;
        AuthStateUserInfo {
            id,
            username: "alice".into(),
        }
    }

    async fn app(db: &DatabaseConnection, user: AuthStateUserInfo) -> impl Endpoint {
        let services = services(db.clone()).await;
        services.config.lock().await.store.http.client_ip_header = Some(IP_HEADER.into());
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let storage = SharedSessionStorage::new(db.clone());
        Route::new()
            .at("/as-ticket", get(as_ticket))
            .at("/as-bob", get(as_bob))
            .at("/state", get(state))
            .at("/complete", get(complete))
            .at("/start", get(start))
            .data(SessionStore::new())
            .data(ctx)
            .data(user)
            .data(storage.clone())
            .with(ServerSession::new(session_cookie_config(), storage))
    }

    async fn open_sessions_of(db: &DatabaseConnection, user: &AuthStateUserInfo) -> u64 {
        UserSession::Entity::find()
            .filter(UserSession::Column::UserId.eq(user.id))
            .filter(UserSession::Column::Ended.is_null())
            .count(db)
            .await
            .unwrap()
    }

    fn cookie_of(resp: &TestResponse) -> String {
        resp.0
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(ToOwned::to_owned)
            .expect("a cookie")
    }

    /// A sign-in in progress goes on for its own account only: once the name
    /// has passed to another account, the browser starts a new one for that.
    #[tokio::test]
    async fn a_sign_in_in_progress_is_not_reused_for_the_next_account_of_the_name() {
        let db = memory_db().await;
        let first = alice(&db).await;
        let cli = TestClient::new(app(&db, first.clone()).await);
        let resp = cli.get("/start").send().await;
        resp.assert_status_is_ok();
        let cookie = cookie_of(&resp);
        resp.assert_text(first.id.to_string()).await;

        User::ActiveModel {
            id: Set(first.id),
            username: Set("alice2".into()),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();
        let next = alice(&db).await;

        let resp = cli.get("/start").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        resp.assert_text(next.id.to_string()).await;

        // The first account's sign-in does not complete under its old name.
        let resp = cli.get("/complete").send().await;
        resp.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(open_sessions_of(&db, &first).await, 0);
    }

    /// A password, OTP, passkey or API sign-in completes through
    /// `authorize_session` alone: on a ticket session it is refused with 403
    /// before anything is written, and the session stays a ticket session.
    #[tokio::test]
    async fn a_sign_in_on_a_ticket_session_is_refused_and_it_stays_a_ticket() {
        let db = memory_db().await;
        let user = alice(&db).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli.get("/as-ticket").send().await;
        resp.assert_status_is_ok();
        let cookie = cookie_of(&resp);

        let resp = cli.get("/complete").header("cookie", &cookie).send().await;
        resp.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(open_sessions_of(&db, &user).await, 0);

        let resp = cli.get("/state").header("cookie", &cookie).send().await;
        resp.assert_text("ticket sso=false").await;
    }

    /// A sign-in that is not an SSO return never stamps the SSO clock.
    #[tokio::test]
    async fn a_sign_in_without_sso_upgrades_to_user_and_never_stamps_the_sso_clock() {
        let db = memory_db().await;
        let user = alice(&db).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli.get("/complete").send().await;
        resp.assert_status_is_ok();
        let cookie = cookie_of(&resp);

        let resp = cli.get("/state").header("cookie", &cookie).send().await;
        resp.assert_text("user sso=false").await;
    }

    /// As an administrator leaves the user by narrowing their allowed ranges
    /// during the sign-in.
    async fn narrow_ranges(db: &DatabaseConnection, user: &AuthStateUserInfo) {
        User::ActiveModel {
            id: Set(user.id),
            allowed_ip_ranges: Set(serde_json::json!(["10.0.0.0/8"])),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_web_sign_in_completing_outside_the_users_ranges_is_refused() {
        let db = memory_db().await;
        let user = alice(&db).await;
        narrow_ranges(&db, &user).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli.get("/complete").header(IP_HEADER, OUTSIDE).send().await;

        resp.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(open_sessions_of(&db, &user).await, 0);
    }

    #[tokio::test]
    async fn a_web_sign_in_completing_inside_the_users_ranges_is_admitted() {
        let db = memory_db().await;
        let user = alice(&db).await;
        narrow_ranges(&db, &user).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli.get("/complete").header(IP_HEADER, INSIDE).send().await;

        resp.assert_status_is_ok();
        resp.assert_text("alice").await;
        assert_eq!(open_sessions_of(&db, &user).await, 1);
    }

    #[tokio::test]
    async fn a_web_sign_in_of_a_deleted_user_is_refused() {
        let db = memory_db().await;
        let user = alice(&db).await;
        User::Entity::delete_by_id(user.id).exec(&db).await.unwrap();
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli.get("/complete").header(IP_HEADER, INSIDE).send().await;

        resp.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(open_sessions_of(&db, &user).await, 0);
    }

    /// A second sign-in on a signed-in browser session gets a new session,
    /// which is judged too: refused, the browser is signed in as nobody.
    #[tokio::test]
    async fn a_refused_sign_in_over_another_users_session_leaves_nobody_signed_in() {
        let db = memory_db().await;
        let user = alice(&db).await;
        narrow_ranges(&db, &user).await;
        let cli = TestClient::new(app(&db, user.clone()).await);
        let resp = cli.get("/as-bob").header(IP_HEADER, OUTSIDE).send().await;
        resp.assert_status_is_ok();
        let cookie = cookie_of(&resp);

        let resp = cli
            .get("/complete")
            .header("cookie", &cookie)
            .header(IP_HEADER, OUTSIDE)
            .send()
            .await;
        resp.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(open_sessions_of(&db, &user).await, 0);

        let resp = cli.get("/state").header("cookie", &cookie).send().await;
        resp.assert_text("none sso=false").await;
    }
}
