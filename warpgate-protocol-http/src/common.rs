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
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{Protocol, UserSessionId, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
pub use warpgate_common_http::auth::is_localhost_host;
use warpgate_common_http::ext::{
    construct_control_plane_url, construct_external_url, is_navigation_request,
};
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::ticket_query::without_ticket_query_param;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
    X_WARPGATE_CLUSTER_IDENTITY, X_WARPGATE_CLUSTER_IDENTITY_TOKEN, X_WARPGATE_TOKEN,
    is_cluster_peer_request,
};
use warpgate_core::live_streams::host_binding;
use warpgate_core::{ConfigProvider, WarpgateServerHandle, vet_credential_bearer};
use warpgate_db_entities::User;
use warpgate_sso::WarpgateIdToken;

use crate::catchall::{
    PublicTargetDecision, is_warpgate_management_path, resolve_public_target_decision,
    ticket_session_bound_host,
};
use crate::middleware::ticket::TemporaryTicketSession;
use crate::middleware::{
    assert_mfa_setup_gate, credentials_refused_on_bound_host, is_session_bootstrap_path,
    target_bound_to_request_host, warpgate_surface_path,
};
use crate::session::SessionStore;
use crate::session_storage::SharedSessionStorage;
use crate::step_up::{StepUpSessionExt, is_session_step_up_stale};
use crate::unauthenticated_page::unauthenticated_page;

pub const PROTOCOL_NAME: Protocol = Protocol::Http;
static TARGET_SESSION_KEY: &str = "target_name";
static AUTH_SESSION_KEY: &str = "auth";
static AUTH_SSO_LOGIN_STATE: &str = "auth_sso_login_state";
/// A target-host session's authorization ([`BoundSessionAuthorization`]).
/// Kept apart from [`AUTH_SESSION_KEY`] so that no code reading that key,
/// an older release's included, takes it for a sign-in that counts anywhere.
pub(crate) static BOUND_AUTH_SESSION_KEY: &str = "cove_bound_auth";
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
/// not count. The cookie is `SameSite=Lax` and shared with every target
/// subdomain, which is the same site, so the browser attaches it to requests
/// from target pages (and to top-level navigations from other sites) - hence
/// `same-site` is no better than `cross-site`. Target traffic is left alone; targets do their own CSRF
/// checks. A request without `Origin`, `Referer` or `Sec-Fetch-Site` did not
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
    fn parse(json: &str) -> Option<Self> {
        serde_json::from_str(json).ok()
    }

    // HACK: for getting the session state out of an already serialized session
    pub fn from_session_entries(entries: &BTreeMap<String, serde_json::Value>) -> Option<Self> {
        Self::parse(entries.get(AUTH_SSO_LOGIN_STATE)?.as_str()?)
    }
}

/// A browser session on a host bound to an HTTP target, given by a handoff
/// from the control plane (`crate::handoff`). It counts only for requests to
/// that target on that host ([`BoundSessionAuthorization::counts_on`]), and it
/// shares the user session of the control-plane sign-in it came from, so
/// signing out there ends it too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundSessionAuthorization {
    pub user_id: Uuid,
    pub username: String,
    pub target_id: Uuid,
    pub hostname: String,
}

impl BoundSessionAuthorization {
    /// Whether this session counts for a request whose host is bound to
    /// `bound` (`(target id, binding)`, `None` for a host that is not bound),
    /// on `path`: a request proxied to its own target on its own host, or the
    /// host-local sign-out. Never on Warpgate's other routes, and never on
    /// another host.
    pub fn counts_on(&self, bound: Option<(Uuid, &str)>, method: &Method, path: &str) -> bool {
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
            Some(path) => path == "/api/auth/logout" && method == Method::POST,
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

pub async fn is_user_admin(ctx: &AuthenticatedRequestContext) -> poem::Result<bool> {
    // A user is an administrator if they hold any admin permission. Resolved through the one
    // shared permission loader so this can't drift from the endpoint gate or the /info UI.
    Ok(warpgate_admin::api::admin_permission_set(ctx)
        .await
        .map_err(InternalServerError)?
        .is_admin())
}

/// Run the per-request authentication gate.
///
/// Returns `Ok(Ok(output))` when the request is authenticated (the wrapped
/// endpoint was called), or `Ok(Err(req))` when it is not — handing the
/// untouched `Request` back to the caller so it can build a redirect / 401
/// response (see `page_auth`, which needs the request to compute an SSO
/// auto-redirect on the unauthenticated path).
pub async fn _inner_auth<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Result<E::Output, Request>> {
    let ctx = Option::<Data<&AuthenticatedRequestContext>>::from_request_without_body(&req).await?;
    let Some(ctx) = ctx else {
        return Ok(Err(req));
    };

    // Per-session SSO step-up gate. If the session is authed as a `User` (not
    // a ticket, not an API token) and the configured HTTP interval has elapsed
    // since the last SSO handshake on this session, force a re-login: log the
    // browser session out, then hand the request back so that the surrounding
    // `page_auth` / `endpoint_auth` wrapper redirects to the gateway login page
    // (or answers 401). Tickets / tokens / anonymous fall through unchanged - we
    // only pay the config-lock + session-read cost on the `User` path.
    if let RequestAuthorization::Session(session_auth @ SessionAuthorization::User { .. }) =
        &ctx.auth
    {
        // Pull the interval first; absent config -> feature off, skip the
        // session read entirely to keep the hot path cheap.
        let interval = http_step_up_interval(ctx.services()).await;
        if interval.is_some() {
            let session = <&Session>::from_request_without_body(&req).await?;
            let last_sso_at = session.get_last_sso_at();
            if is_session_step_up_stale(
                Some(session_auth),
                last_sso_at,
                interval,
                OffsetDateTime::now_utc(),
            ) {
                info!(
                    username = %session_auth.username(),
                    has_stamp = last_sso_at.is_some(),
                    "HTTP step-up required: session last_sso_at is stale or missing"
                );
                if session.get_auth().is_none() && session.get_bound_auth().is_some() {
                    // A target-host session shares its user session with the
                    // control plane and every other bound host: drop only
                    // this host's browser session. The caller then starts a
                    // new handoff, which carries the control plane's stamp
                    // and sends the browser to sign in there if that is
                    // stale too. Ending the login here would let any page on
                    // a sibling host sign the user out everywhere.
                    session.purge();
                    return Ok(Err(req));
                }
                force_step_up(&req, session).await?;
                return Ok(Err(req));
            }
        }
    }

    return ep.call(req).await.map(Ok);
}

/// The control plane's forced re-login when its session's SSO stamp is
/// stale: ends the login, then clears the browser session for the login flow
/// the caller sends it to.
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
    crate::api::common::end_login(
        session,
        keep.as_deref(),
        session_middleware.0,
        &ctx.services().db,
    )
    .await;
    session.clear();
    info!("Logout requested");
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
        // Public-target bypass. If the request resolves to an HTTP target
        // with `public: true`, anonymous and session-authed clients are routed
        // through to the catchall without the normal session/role gate: a
        // logged-in visitor as themselves on their own session, anyone else
        // on a throwaway `<public>` session. Admin/user/cluster tokens get a
        // 401 (they are not proxy-scoped). `page_auth` only wraps the catchall
        // mount, so this never runs on the `/@warpgate` routes.
        match try_public_target_bypass(&req).await? {
            PublicBypassOutcome::Bypass { ctx, target_id } => {
                // Override any pre-existing AuthenticatedRequestContext with
                // a target-scoped Ticket-style auth so the catchall's Ticket
                // arm (resolve by target_id, no role check) routes the request
                // to the resolved public target. `_inner_auth`'s SSO step-up
                // logic is gated on `Session(User { .. })` and so is also
                // skipped.
                let checked = req
                    .data::<AuthenticatedRequestContext>()
                    .map(|actx| actx.auth.clone());
                let (req, auth) = onto_public_target_session(req, target_id, checked.as_ref());
                let synthetic_ctx = ctx.to_authenticated(RequestAuthorization::Session(auth));
                return Ok(ep.data(synthetic_ctx).call(req).await?.into_response());
            }
            PublicBypassOutcome::Reject401 => {
                return Err(poem::Error::from_string(
                    "API tokens are not valid for public-target proxy access",
                    StatusCode::UNAUTHORIZED,
                ));
            }
            PublicBypassOutcome::NotApplicable => {}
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
                // flashing the gateway login SPA. Otherwise fall through to the
                // login page / 401 ([`login_redirect`]).
                if let Some(resp) = try_auto_sso_redirect(&req).await? {
                    return Ok(resp);
                }
                Ok(login_redirect(&req).await)
            }
        }
    })
}

/// Pure decision for the single-provider SSO auto-redirect. Kept side-effect
/// free so every branch can be unit-tested without a `Services` fixture.
///
/// Returns true iff the feature is enabled, exactly one SSO provider is
/// configured, the request is a top-level browser navigation, the break-glass
/// `?login=password` bypass is absent, and the target is not a Warpgate
/// management path.
pub(crate) const fn should_auto_sso_redirect(
    sso_auto_redirect_enabled: bool,
    sso_provider_count: usize,
    is_navigation: bool,
    has_password_bypass: bool,
    is_management_path: bool,
) -> bool {
    sso_auto_redirect_enabled
        && sso_provider_count == 1
        && is_navigation
        && !has_password_bypass
        && !is_management_path
}

/// Break-glass: a `?login=password` query param bypasses the auto-redirect so
/// an operator can always reach the SPA password login.
fn request_has_password_bypass(req: &Request) -> bool {
    req.uri().query().is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == "login" && v == "password")
    })
}

/// On the unauthenticated navigation path, consult the `sso_auto_redirect`
/// parameter + configured SSO providers and, when appropriate, initiate an SSO
/// login and return a 302 to the IdP authorize URL. Returns `Ok(None)` to let
/// the caller fall through to the normal gateway redirect / 401.
///
/// "Navigation" is upstream's [`is_navigation_request`], the same test that
/// decides whether the gateway redirect is a 302 or a 401, so the
/// auto-redirect fires on exactly the requests that would otherwise be sent
/// to the login page.
async fn try_auto_sso_redirect(req: &Request) -> poem::Result<Option<Response>> {
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;

    let is_navigation = is_navigation_request(req);
    let has_password_bypass = request_has_password_bypass(req);
    let is_management_path = is_warpgate_management_path(req.uri().path());

    // Cheap gates first — avoid the DB read + config lock unless the request
    // could actually be redirected.
    if !is_navigation || has_password_bypass || is_management_path {
        return Ok(None);
    }
    // A bound host signs no one in: its visitors get a handoff instead.
    if !matches!(gateway_pages_for(req).await, GatewayPages::Here) {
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
    // lock before calling the SSO helper, which re-locks it internally.
    let sole_provider = {
        let config = ctx.services().config.lock().await;
        let providers = &config.store.sso_providers;
        if should_auto_sso_redirect(
            sso_auto_redirect_enabled,
            providers.len(),
            is_navigation,
            has_password_bypass,
            is_management_path,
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
        // Provider vanished between the count check and the start (race), or the
        // request host is incompatible with the provider's return-URL domain.
        // Fall through to the normal login page rather than erroring.
        _ => Ok(None),
    }
}

/// Result of `try_public_target_bypass`. See [`page_auth`] for how each
/// arm is handled.
enum PublicBypassOutcome {
    /// Public target resolved; route through with a synthetic Ticket auth
    /// context (see [`onto_public_target_session`]) so the catchall sees a
    /// target-scoped session.
    Bypass {
        ctx: UnauthenticatedRequestContext,
        target_id: Uuid,
    },
    /// Public target resolved but the request carries an admin/user/cluster
    /// token — return 401.
    Reject401,
    /// No bypass applies; existing auth flow runs unchanged.
    NotApplicable,
}

/// The username an anonymous public-target request is served under.
const PUBLIC_USERNAME: &str = "<public>";

/// The identity an anonymous public-target request is served under.
/// `Uuid::nil()` and `"<public>"` are reachable through no credential path, so
/// the audit log shows the bypass rather than impersonating a real user.
fn public_session_authorization(target_id: Uuid) -> SessionAuthorization {
    SessionAuthorization::Ticket {
        user_id: Uuid::nil(),
        username: PUBLIC_USERNAME.into(),
        target_id,
        ticket_id: None,
    }
}

/// True for the throwaway session's `<public>` authorization. It only routes
/// an anonymous request to its public target and names no one, so the proxy
/// sends no identity headers for it, as it sent none for an anonymous public
/// request before 0.29.1 (an app must never see `<public>` as a user).
///
/// Decided on the nil user id alone, which no credential path produces. The
/// username is not consulted: a real user may carry the name `<public>`.
pub(crate) fn is_public_session_authorization(auth: &SessionAuthorization) -> bool {
    auth.user_id().is_nil()
}

/// Moves a public-target request onto a throwaway session that is never
/// stored, the way `TicketMiddleware` treats header-borne tickets.
///
/// The visitor's real cookie session is left untouched, so no cookie is set
/// on a public host and nothing about the bypass outlives the request.
/// Logged-in visitors and holders of a ticket for this target never come here
/// (see [`onto_public_target_session`]). The
/// `SessionStore` recognises the request by its ticket key and serves every
/// public request for a target from one unstored session per node.
///
/// Never write the synthetic authorization into the real cookie session: the
/// catchall's Ticket arm would keep honouring it after `public` is turned off.
fn onto_throwaway_public_session(mut req: Request, target_id: Uuid) -> Request {
    let throwaway = Session::default();
    throwaway.set_auth(public_session_authorization(target_id));
    req.extensions_mut().insert(throwaway);
    req.set_data(TemporaryTicketSession);
    req
}

/// Picks the session and the target-scoped authorization a public-target
/// request is served under.
///
/// The visitor is named only by `checked`, the authorization
/// [`inject_request_authorization`] accepted for this request on this host,
/// never by what the cookie session holds: on a host bound to a target that
/// is the target-host session handed off for this target and host
/// ([`BoundSessionAuthorization::counts_on`]), and never a control-plane
/// sign-in, which counts on no bound host.
///
/// A visitor accepted as a user keeps their session: the proxied request
/// carries their username, and the target session opens under their own user
/// session. The authorization is a `Ticket` for the target in their name, so
/// the catchall's Ticket arm skips the role check and the target session is
/// stamped with the same user. Nothing is written to their session.
///
/// A visitor holding a ticket issued for this same target keeps its own
/// session too, whether the ticket came in a header (a temporary session keyed
/// by the ticket) or in the query (the cookie session): the proxied request
/// carries the ticket's user with authentication type `ticket`, the target
/// session opens under the session that ticket authorized, and the ticket's
/// id stays attached to it. A ticket is scoped to the one target it was
/// issued for, so a ticket for any other target asserts no identity here.
///
/// Anyone else (anonymous, a session not accepted here, a session that
/// would name someone other than `checked` upstream, or a ticket for a
/// different target) is moved onto the throwaway `<public>` session.
fn onto_public_target_session(
    req: Request,
    target_id: Uuid,
    checked: Option<&RequestAuthorization>,
) -> (Request, SessionAuthorization) {
    // The proxy names the user the request's session holds (its own
    // authorization, else its target-host one), so a visitor is kept on
    // that session only when it names the same user as `checked`.
    let session_user = req.extensions().get::<Session>().and_then(|session| {
        session
            .get_auth()
            .or_else(|| {
                session
                    .get_bound_auth()
                    .map(|bound| bound.as_session_authorization())
            })
            .map(|auth| auth.user_id())
    });
    let visitor = match checked {
        Some(RequestAuthorization::Session(auth)) if session_user == Some(auth.user_id()) => {
            Some(auth.clone())
        }
        _ => None,
    };
    match visitor {
        Some(SessionAuthorization::User { user_id, username }) => (
            req,
            SessionAuthorization::Ticket {
                user_id,
                username,
                target_id,
                ticket_id: None,
            },
        ),
        Some(SessionAuthorization::Ticket {
            user_id,
            username,
            target_id: ticket_target_id,
            ticket_id,
        }) if !user_id.is_nil() && ticket_target_id == target_id => (
            req,
            SessionAuthorization::Ticket {
                user_id,
                username,
                target_id,
                ticket_id,
            },
        ),
        _ => (
            onto_throwaway_public_session(req, target_id),
            public_session_authorization(target_id),
        ),
    }
}

/// Inspect the request and decide whether the public-target bypass should
/// fire. On `Bypass`, hands back the target row's id so `page_auth` can build
/// a `Ticket`-style `AuthenticatedRequestContext` pinned to it and the
/// catchall's Ticket arm proxies the request without role checks.
async fn try_public_target_bypass(req: &Request) -> poem::Result<PublicBypassOutcome> {
    // Defence-in-depth: never bypass auth on Warpgate's own management
    // surfaces. `/@warpgate*` and `/_warpgate*` are nested ahead of the
    // catchall so `page_auth` should not see them, but the guard keeps the
    // guarantee from depending on routing order.
    if is_warpgate_management_path(req.uri().path()) {
        return Ok(PublicBypassOutcome::NotApplicable);
    }

    let unauth_ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(req).await?;
    let host = unauth_ctx.trusted_host_header(req);

    // If `inject_request_authorization` already attached an
    // `AuthenticatedRequestContext`, use its `auth` so the decision helper
    // sees the real authorization state (tokens get rejected at the bypass
    // instead of silently proxying).
    let auth_ctx = Option::<Data<&AuthenticatedRequestContext>>::from_request_without_body(req)
        .await
        .ok()
        .flatten();
    let auth_ref = auth_ctx.as_deref().map(|c| &c.auth);

    let (resolved, decision) =
        resolve_public_target_decision(unauth_ctx.services(), host.as_deref(), auth_ref).await?;

    match decision {
        PublicTargetDecision::Bypass => {
            // FAIL CLOSED. `resolve_public_target_decision` only ever returns
            // `Bypass` alongside `Some(target)`, so this arm is unreachable
            // today -- but it is reachable in the TYPE, and on the path that
            // decides whether to SKIP AUTHENTICATION, refusing the bypass
            // costs a public visitor one ordinary login prompt, where a panic
            // would be a denial of service.
            let Some((target, _opts)) = resolved else {
                tracing::warn!(
                    "public-target bypass resolved to Bypass with no target; \
                     refusing the bypass and falling through to normal auth"
                );
                return Ok(PublicBypassOutcome::NotApplicable);
            };
            Ok(PublicBypassOutcome::Bypass {
                ctx: unauth_ctx.0.clone(),
                target_id: target.id,
            })
        }
        PublicTargetDecision::Reject401 => Ok(PublicBypassOutcome::Reject401),
        PublicTargetDecision::NotApplicable => Ok(PublicBypassOutcome::NotApplicable),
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
/// flow was not authenticated by its ticket, and the ticket is not carried
/// along: `next` travels through the browser's address bar and the query of
/// the login requests, which are logged.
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
/// is not already; elsewhere it is [`gateway_redirect`]. If the host's binding
/// cannot be resolved, no control-plane host is configured, or the request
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
            target_id,
        } => match handoff_redirect(req, &control_plane, target_id, &binding).await {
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
/// without a `next`: a session is host-only and does not carry back to this
/// host. The address is built from configuration only, never from the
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
    /// host, whose origin is built from configuration only.
    ControlPlane {
        control_plane: url::Url,
        binding: String,
        target_id: Uuid,
    },
    /// The host is, or may be, bound, and there is nowhere to send the
    /// browser: the lookup failed or no control-plane host is configured.
    Unavailable,
}

pub(crate) async fn gateway_pages_for(req: &Request) -> GatewayPages {
    let Some(ctx) = req.data::<UnauthenticatedRequestContext>() else {
        return GatewayPages::Here;
    };
    let target = match target_bound_to_request_host(ctx, req).await {
        Ok(None) => return GatewayPages::Here,
        Ok(Some(target)) => target,
        Err(error) => {
            tracing::warn!(%error, "Could not resolve the request host to a target; not redirecting to Warpgate's pages");
            return GatewayPages::Unavailable;
        }
    };
    let control_plane = {
        let config = ctx.services().config.lock().await;
        construct_control_plane_url(&config).await
    };
    match (control_plane, host_binding(&target.options)) {
        (Ok(control_plane), Some(binding)) => GatewayPages::ControlPlane {
            control_plane,
            binding,
            target_id: target.id,
        },
        _ => {
            tracing::warn!(target = %target.name, "No control-plane host is configured to send a browser on a bound host to");
            GatewayPages::Unavailable
        }
    }
}

/// Starts a handoff for an unauthenticated navigation on the host bound to
/// `target_id` at `binding` (`crate::handoff`): records it, gives the browser
/// the nonce cookie, and sends it to the control plane's handoff start. The
/// page to return to is this request's path on this host. `None` for a
/// request that is not a navigation, not over HTTPS (the nonce cookie is a
/// `__Host-` cookie), or when the handoff cannot be recorded. A source
/// address past its rate limit, or a full handoff store, gets a plain
/// refusal and records nothing.
async fn handoff_redirect(
    req: &Request,
    control_plane: &url::Url,
    target_id: Uuid,
    binding: &str,
) -> Option<Response> {
    if !is_https_navigation(req) {
        return None;
    }
    let next = next_after_login(req).filter(|next| next.starts_with('/'))?;
    open_handoff(req, control_plane, target_id, binding, &next, false).await
}

/// Whether `req` is a top-level navigation over HTTPS, as a handoff needs:
/// its nonce cookie is a `__Host-` cookie.
pub fn is_https_navigation(req: &Request) -> bool {
    req.data::<UnauthenticatedRequestContext>()
        .is_some_and(|ctx| ctx.trusted_proto(req) == http::uri::Scheme::HTTPS)
        && is_navigation_request(req)
}

/// Opens a handoff for the host bound to `target_id` at `binding`, to come
/// back to `next` (a path on that host), and answers with the nonce cookie
/// and the redirect to the control plane's handoff start. Shared by
/// [`handoff_redirect`] and the handoff's begin route
/// (`crate::handoff::begin_endpoint`); it changes no session. `None` when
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
    target_id: Uuid,
    binding: &str,
    next: &str,
    password_form: bool,
) -> Option<Response> {
    let ctx = req.data::<UnauthenticatedRequestContext>()?;
    if !crate::handoff::within_rate_limit(req, ctx.services(), crate::handoff::Step::Open).await {
        return Some(crate::handoff::rate_limited());
    }
    let opened = crate::handoff::open(
        &ctx.services().db,
        target_id,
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
        let reusable = {
            let state = state.lock().await;
            // A terminally rejected attempt can never accept another
            // credential, so a retry must start a fresh one.
            username_eq_ci(&state.user_info().username, username)
                && !matches!(state.verify(), AuthResult::Rejected)
        };
        if reusable {
            return Ok(state);
        }
    }

    // Pass the browser session id so the auth state is keyed by it: a web
    // approval landing on another node resolves the owner from the session's
    // `node_id` in the DB (see `api::auth::auth_state_owner`). Every caller is
    // a login entry point, so a stale cookie is replaced rather than refused.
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

    // A target-host session names the user session it shares with the
    // control plane, under which that sign-in's own auth state is kept: it
    // carries no login attempt of its own.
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
    // anything is written. The SSO start and return refuse it on their own
    // as well.
    if is_ticket_session(session) {
        warn!("Sign-in refused: the browser session is authorized by a ticket");
        return Err(WarpgateError::TicketSessionSignIn);
    }

    let mut server_handle = session_middleware
        .lock()
        .await
        .handle_for_request(req, ctx)
        .await
        .context("resolving session handle")?;

    // Judged from the address of the request that completes the sign-in,
    // as every later request of the session is.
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
            discard_login_session(session_middleware.0, session, ctx, &server_handle).await;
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
                    discard_login_session(session_middleware.0, session, ctx, &server_handle).await;
                }
                return Err(error);
            }
        }
        // The sign-in is refused where it completes: the attempt's session
        // ends, and the browser starts over on a fresh one.
        Err(error @ WarpgateError::UserNoLongerAdmitted) => {
            discard_login_session(session_middleware.0, session, ctx, &server_handle).await;
            return Err(error);
        }
        Err(error) => return Err(error),
    }

    if let Some(rotation) = SessionRotation::for_request(req).await? {
        rotation.apply(session).await?;
    }

    session.set_auth(SessionAuthorization::User {
        user_id: user_info.id,
        username: user_info.username,
    });
    warpgate_common_http::auth::stamp_session_auth_time(session);

    Ok(())
}

/// Whether the browser session is authorized by a ticket. Such a session
/// may not sign in: [`authorize_session`], the SSO start and the SSO return
/// each refuse it with 403.
pub(crate) fn is_ticket_session(session: &Session) -> bool {
    matches!(
        session.get_auth(),
        Some(SessionAuthorization::Ticket { .. })
    )
}

/// Ends the user session behind this browser session and clears the browser
/// session, so the next request starts on a fresh one.
async fn discard_login_session(
    store: &Arc<Mutex<SessionStore>>,
    session: &Session,
    ctx: &UnauthenticatedRequestContext,
    server_handle: &Arc<Mutex<WarpgateServerHandle>>,
) {
    let id = server_handle.lock().await.user_session_id();
    store.lock().await.remove_session(session);
    warpgate_core::State::remove_session(&ctx.services().state, id).await;
    session.clear();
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
    Ok(User::Entity::find_by_id(user_id)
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
) -> poem::Result<E::Output> {
    // Reinject a per-request copy so the parameter cache is request-scoped
    // rather than shared with the startup singleton.
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
        .await?
        .for_request();
    let session = <&Session>::from_request_without_body(&req).await?;
    let is_cluster_peer = is_cluster_peer_request(&req);

    let mut session_auth = session.get_auth();
    // A control-plane sign-in never counts on a host bound to a target, and a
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
        if signed_in && !matches!(host_target, Ok(None)) {
            tracing::debug!("Control-plane session ignored on a host bound to a target");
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
                // later sign-in.
                match crate::step_up::is_superseded(session, &ctx.services().db).await {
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
                req.uri().path(),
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
                req.uri().path(),
            );
            session_auth = None;
        } else if is_cross_origin_api_request(&req, request_host.as_deref(), &accepted) {
            tracing::warn!(
                "Session cookie ignored for cross-origin {} {}",
                req.method(),
                req.uri().path()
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
        // additional span to include the session_username for token requests
        let span = match &auth {
            RequestAuthorization::UserToken { username, .. } => {
                tracing::info_span!("API token", session_username = %username)
            }
            _ => tracing::Span::none(),
        };
        // build context and attach it instead of raw authorization
        let actx = ctx.to_authenticated(auth);
        assert_mfa_setup_gate(&actx, &req, session).await?;
        Ok(ep.data(actx).data(ctx).call(req).instrument(span).await?)
    } else {
        Ok(ep.data(ctx).call(req).await?)
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common_http::ext::is_navigation_request;

    use super::{
        StatusCode, gateway_redirect, host_is_subdomain_of_or_equal, request_has_password_bypass,
        should_auto_sso_redirect,
    };

    const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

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

    /// A target-host session counts for its own target on its own host
    /// (port, case and a trailing dot aside), on proxied paths and the
    /// host-local sign-out only.
    #[test]
    fn bound_session_counts_only_on_its_own_target_and_host() {
        use http::Method;

        use super::BoundSessionAuthorization;

        let target_id = uuid::Uuid::new_v4();
        let auth = BoundSessionAuthorization {
            user_id: uuid::Uuid::new_v4(),
            username: "alice".into(),
            target_id,
            hostname: "vm.example.test:8443".into(),
        };
        let here = Some((target_id, "vm.example.test:8443"));
        for (bound, method, path, expected) in [
            (here, Method::GET, "/", true),
            (here, Method::POST, "/app/form", true),
            (here, Method::DELETE, "/api/things/1", true),
            (
                Some((target_id, "VM.example.test.")),
                Method::GET,
                "/",
                true,
            ),
            (here, Method::POST, "/@warpgate/api/auth/logout", true),
            (here, Method::POST, "/_warpgate/api/auth/logout", true),
            (here, Method::GET, "/@warpgate/api/auth/logout", false),
            (here, Method::GET, "/@warpgate/api/info", false),
            (here, Method::GET, "/@warpgate", false),
            (here, Method::GET, "/@warpgate/admin/api/users", false),
            (here, Method::POST, "/@warpgate/api/sso/logout", false),
            (None, Method::GET, "/", false),
            (
                Some((uuid::Uuid::new_v4(), "vm.example.test:8443")),
                Method::GET,
                "/",
                false,
            ),
            (
                Some((target_id, "vm2.example.test:8443")),
                Method::GET,
                "/",
                false,
            ),
        ] {
            assert_eq!(
                auth.counts_on(bound, &method, path),
                expected,
                "{bound:?} {method} {path}"
            );
        }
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
        assert!(should_auto_sso_redirect(true, 1, true, false, false));
    }

    #[test]
    fn auto_sso_redirect_disabled_by_default() {
        // Feature off → never redirect regardless of other inputs.
        assert!(!should_auto_sso_redirect(false, 1, true, false, false));
    }

    #[test]
    fn auto_sso_redirect_requires_exactly_one_provider() {
        // Zero providers → nothing to redirect to.
        assert!(!should_auto_sso_redirect(true, 0, true, false, false));
        // Multiple providers → user must choose, keep the SPA.
        assert!(!should_auto_sso_redirect(true, 2, true, false, false));
    }

    #[test]
    fn auto_sso_redirect_only_on_navigation() {
        // Non-navigation (fetch/XHR) must not be hijacked into a 302.
        assert!(!should_auto_sso_redirect(true, 1, false, false, false));
    }

    #[test]
    fn auto_sso_redirect_break_glass_bypass() {
        // ?login=password forces the SPA login even when otherwise eligible.
        assert!(!should_auto_sso_redirect(true, 1, true, true, false));
    }

    #[test]
    fn auto_sso_redirect_skips_management_paths() {
        // Warpgate's own admin/gateway surfaces are never auto-redirected.
        assert!(!should_auto_sso_redirect(true, 1, true, false, true));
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
mod public_session_tests {
    //! The public-target bypass: an anonymous visitor runs on a throwaway
    //! `<public>` session whose writes never reach a cookie, so a browser
    //! keeps working across requests, and goes upstream with no identity
    //! headers; a logged-in visitor is proxied as themselves, on their own
    //! session, and keeps their login; a ticket issued for the target is
    //! proxied as its user, on the session that ticket authorized, while a
    //! ticket for another target is served as anonymous.
    use poem::session::{CookieConfig, MemoryStorage, ServerSession, Session};
    use poem::test::{TestClient, TestResponse};
    use poem::web::{Data, Path};
    use poem::{Endpoint, EndpointExt, Request, Route, get, handler};
    use uuid::Uuid;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};

    use super::{SessionExt, public_session_authorization};
    use crate::middleware::ticket::{TemporaryTicketSession, ticket_session_key};
    use crate::proxy::upstream_headers_for_test;

    /// [`super::onto_public_target_session`] with the authorization the
    /// request's session holds, as `inject_request_authorization` accepts it
    /// on a host where that session counts.
    fn onto_public_target_session(
        req: Request,
        target_id: Uuid,
    ) -> (Request, SessionAuthorization) {
        let checked = req
            .extensions()
            .get::<Session>()
            .and_then(SessionExt::get_auth)
            .map(RequestAuthorization::Session);
        super::onto_public_target_session(req, target_id, checked.as_ref())
    }

    /// The visitor is named by the authorization accepted for the request,
    /// never by what its session holds: a session signed in as a user, or
    /// holding a ticket for this target, that was not accepted here (as a
    /// control-plane sign-in is not on a target's own host) is served as
    /// `<public>` on the throwaway session, and its own session is left
    /// alone.
    #[tokio::test]
    async fn a_session_not_accepted_here_names_no_one() {
        for held in [
            SessionAuthorization::User {
                user_id: user_id_of("alice"),
                username: "alice".into(),
            },
            SessionAuthorization::Ticket {
                user_id: user_id_of("alice"),
                username: "alice".into(),
                target_id: TARGET,
                ticket_id: Some(TICKET),
            },
        ] {
            let session = Session::default();
            session.set_auth(held.clone());

            // Not accepted at all, or accepted as someone the session does
            // not name upstream.
            let bob = RequestAuthorization::Session(SessionAuthorization::User {
                user_id: user_id_of("bob"),
                username: "bob".into(),
            });
            for checked in [None, Some(&bob)] {
                let mut req = Request::builder().finish();
                req.extensions_mut().insert(session.clone());

                let (req, auth) = super::onto_public_target_session(req, TARGET, checked);

                assert!(auth.user_id().is_nil(), "{held:?} {checked:?}: {auth:?}");
                assert_eq!(session_key(&req), Some((Uuid::nil(), TARGET, None)));
                let upstream = upstream_headers_for_test(&req).await;
                assert_eq!(warpgate_headers(&upstream), Vec::<String>::new());
            }
        }
    }

    const TARGET: Uuid = Uuid::from_u128(7);
    const OTHER_TARGET: Uuid = Uuid::from_u128(8);
    const TICKET: Uuid = Uuid::from_u128(5);
    const VISITS_KEY: &str = "test_visits";

    fn user_id_of(name: &str) -> Uuid {
        match name {
            "alice" => Uuid::from_u128(1),
            "bob" => Uuid::from_u128(2),
            _ => Uuid::from_u128(99),
        }
    }

    #[handler]
    fn login(Path(name): Path<String>, session: &Session) -> &'static str {
        session.set_auth(SessionAuthorization::User {
            user_id: user_id_of(&name),
            username: name,
        });
        "logged in"
    }

    /// Stands in for `TicketMiddleware` spending a `?warpgate-ticket=` query
    /// ticket: the ticket's authorization is written into the cookie session.
    #[handler]
    fn ticket_login(
        Path((name, target)): Path<(String, String)>,
        session: &Session,
    ) -> &'static str {
        session.set_auth(SessionAuthorization::Ticket {
            user_id: user_id_of(&name),
            username: name,
            target_id: Uuid::parse_str(&target).unwrap_or_default(),
            ticket_id: Some(TICKET),
        });
        "ticket spent"
    }

    #[handler]
    fn whoami(session: &Session) -> String {
        match session.get_auth() {
            Some(SessionAuthorization::User { username, .. }) => username,
            _ => "nobody".into(),
        }
    }

    /// Stands in for the catchall: it writes to the session it is handed, as
    /// the catchall does, and reports the identity headers the proxy sends
    /// upstream (`user/type`, `-` when absent), which user session the target
    /// session opens under, and how many times that session has served this
    /// target.
    #[handler]
    async fn proxied(
        req: &Request,
        session: &Session,
        ctx_auth: Data<&SessionAuthorization>,
    ) -> String {
        session.set_target_name("public-target".into());
        let visits = session.get::<u32>(VISITS_KEY).unwrap_or(0) + 1;
        session.set(VISITS_KEY, visits);

        let headers = upstream_headers_for_test(req).await;
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("-")
                .to_owned()
        };
        let upstream = format!(
            "{}/{}",
            header("x-warpgate-username"),
            header("x-warpgate-authentication-type")
        );

        // The catchall resolves the target by the ticket's target id, without
        // a role check.
        let SessionAuthorization::Ticket {
            user_id,
            username,
            target_id,
            ticket_id,
        } = ctx_auth.0
        else {
            return format!("not a target-scoped ticket: {:?}", ctx_auth.0);
        };
        if *target_id != TARGET {
            return format!("wrong target: {target_id}");
        }

        // The session store keys a temporary ticket session by its ticket,
        // anything else by the cookie; `start_target_session` then refuses a
        // target authorization whose user is not the session's user.
        let session_owner = match ticket_session_key(req, session) {
            Some((key_user, key_target, None))
                if key_user.is_nil()
                    && key_target == TARGET
                    && user_id.is_nil()
                    && ticket_id.is_none() =>
            {
                "the shared public session".to_owned()
            }
            Some(key) if ticket_id.is_some() && key == (*user_id, *target_id, *ticket_id) => {
                format!("{username}'s own ticket session")
            }
            None => match session.get_auth() {
                Some(SessionAuthorization::User {
                    user_id: session_user,
                    username: session_name,
                }) if session_user == *user_id
                    && session_name == *username
                    && ticket_id.is_none() =>
                {
                    format!("{session_name}'s own session")
                }
                Some(SessionAuthorization::Ticket {
                    user_id: session_user,
                    username: session_name,
                    target_id: session_target,
                    ticket_id: session_ticket,
                }) if session_user == *user_id
                    && session_name == *username
                    && session_target == *target_id
                    && session_ticket.is_some()
                    && session_ticket == *ticket_id =>
                {
                    format!("{session_name}'s own ticket session")
                }
                other => format!("a session that is not the ticket's user: {other:?}"),
            },
            other => format!("wrong session key: {other:?}"),
        };
        format!("{upstream} on {session_owner}, visit {visits}")
    }

    fn app() -> impl Endpoint {
        Route::new()
            .at("/login/:name", get(login))
            .at("/ticket-login/:name/:target", get(ticket_login))
            .at("/whoami", get(whoami))
            .at(
                "/public",
                get(proxied.around(|ep, req| async move {
                    let (req, auth) = onto_public_target_session(req, TARGET);
                    ep.data(auth).call(req).await
                })),
            )
            .with(ServerSession::new(
                CookieConfig::default(),
                MemoryStorage::new(),
            ))
    }

    fn cookie_pair(resp: &TestResponse) -> Option<String> {
        resp.0
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(ToOwned::to_owned)
    }

    async fn log_in(cli: &TestClient<impl Endpoint>, name: &str) -> String {
        let resp = cli.get(format!("/login/{name}")).send().await;
        resp.assert_status_is_ok();
        cookie_pair(&resp).expect("the login sets a cookie")
    }

    /// One visit to the public target on `cookie`, asserting it keeps that
    /// same browser session.
    async fn visit(cli: &TestClient<impl Endpoint>, cookie: &str, expected: &str) {
        let resp = cli.get("/public").header("cookie", cookie).send().await;
        resp.assert_status_is_ok();
        // The catchall's write to the visitor's own session may re-send the
        // cookie; it must still be the same session.
        if let Some(reissued) = cookie_pair(&resp) {
            assert_eq!(reissued, cookie, "the visitor's session was replaced");
        }
        resp.assert_text(expected).await;
    }

    /// Two anonymous requests to a public target both succeed and neither
    /// issues a cookie (0.28.6's synthetic ticket in the real cookie got a
    /// 401 on the second request under 0.29.1's session model), and neither
    /// carries an identity header upstream.
    #[tokio::test]
    async fn anonymous_public_requests_succeed_twice_without_a_cookie_or_identity() {
        let cli = TestClient::new(app());
        for _ in 0..2 {
            let resp = cli.get("/public").send().await;
            resp.assert_status_is_ok();
            resp.assert_header_is_not_exist("set-cookie");
            resp.assert_text("-/- on the shared public session, visit 1")
                .await;
        }
    }

    /// A logged-in visitor reaches a public target on the same cookie, twice,
    /// proxied under their own username on their own session (not the
    /// shared `<public>` one), and still has their own login afterwards.
    #[tokio::test]
    async fn a_logged_in_visitor_reaches_a_public_target_as_themselves() {
        let cli = TestClient::new(app());
        let cookie = log_in(&cli, "alice").await;

        visit(&cli, &cookie, "alice/user on alice's own session, visit 1").await;
        visit(&cli, &cookie, "alice/user on alice's own session, visit 2").await;

        cli.get("/whoami")
            .header("cookie", cookie)
            .send()
            .await
            .assert_text("alice")
            .await;
    }

    /// Two different users on the same public target, interleaved, each go
    /// upstream as themselves on their own session: nothing one user's
    /// visits leave behind is served to the other.
    #[tokio::test]
    async fn two_logged_in_visitors_each_keep_their_own_identity_and_session() {
        let cli = TestClient::new(app());
        let alice = log_in(&cli, "alice").await;
        let bob = log_in(&cli, "bob").await;
        assert_ne!(alice, bob);

        visit(&cli, &alice, "alice/user on alice's own session, visit 1").await;
        visit(&cli, &bob, "bob/user on bob's own session, visit 1").await;
        visit(&cli, &alice, "alice/user on alice's own session, visit 2").await;
        visit(&cli, &bob, "bob/user on bob's own session, visit 2").await;
    }

    async fn identity_headers(auth: &SessionAuthorization) -> (Option<String>, Option<String>) {
        let session = Session::default();
        session.set_auth(auth.clone());
        let mut req = Request::builder().finish();
        req.extensions_mut().insert(session);
        let headers = upstream_headers_for_test(&req).await;
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        };
        (
            header("x-warpgate-username"),
            header("x-warpgate-authentication-type"),
        )
    }

    /// The public session is recognised by construction (a ticket for the
    /// nil user, whatever its name) and sends no identity header upstream.
    #[tokio::test]
    async fn the_public_session_sends_no_identity_headers() {
        for auth in [
            public_session_authorization(TARGET),
            SessionAuthorization::Ticket {
                user_id: Uuid::nil(),
                username: "someone".into(),
                target_id: TARGET,
                ticket_id: None,
            },
        ] {
            assert_eq!(identity_headers(&auth).await, (None, None), "{auth:?}");
        }
    }

    /// A real user named `<public>` is not the public session.
    #[tokio::test]
    async fn a_real_user_named_public_gets_identity_headers() {
        let auth = SessionAuthorization::Ticket {
            user_id: user_id_of("alice"),
            username: "<public>".into(),
            target_id: TARGET,
            ticket_id: None,
        };
        let (username, kind) = identity_headers(&auth).await;
        assert_eq!(username.as_deref(), Some("<public>"));
        assert_eq!(kind.as_deref(), Some("ticket"));
    }

    fn header_values(headers: &http::HeaderMap, name: &str) -> Vec<String> {
        headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect()
    }

    fn warpgate_headers(headers: &http::HeaderMap) -> Vec<String> {
        headers
            .keys()
            .map(|name| name.as_str().to_owned())
            .filter(|name| name.starts_with("x-warpgate-"))
            .collect()
    }

    /// A public-target request carrying `headers` from the caller, on a
    /// browser session holding `logged_in` (none for an anonymous visitor): what
    /// the upstream receives, after the bypass and the proxy's own headers.
    async fn upstream_for(
        logged_in: Option<SessionAuthorization>,
        headers: &[(&str, &str)],
    ) -> http::HeaderMap {
        let mut builder = Request::builder();
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut req = builder.finish();
        // Positive control: the caller's headers really are on the request
        // (poem's builder silently drops a header it cannot parse).
        assert_eq!(req.headers().len(), headers.len(), "{headers:?}");
        let session = Session::default();
        if let Some(auth) = logged_in {
            session.set_auth(auth);
        }
        req.extensions_mut().insert(session);

        let (req, _) = onto_public_target_session(req, TARGET);
        upstream_headers_for_test(&req).await
    }

    /// An anonymous caller who sends their own `x-warpgate-username`, in any
    /// letter case, twice, or as a list, reaches the upstream with no
    /// identity header at all.
    #[tokio::test]
    async fn an_anonymous_caller_cannot_claim_a_username_upstream() {
        for headers in [
            &[("X-Warpgate-Username", "mallory")][..],
            &[("x-WARPGATE-username", "mallory")],
            &[
                ("X-Warpgate-Username", "mallory"),
                ("x-warpgate-username", "admin"),
            ],
            &[("X-Warpgate-Username", "mallory, admin")],
        ] {
            let upstream = upstream_for(None, headers).await;
            assert_eq!(
                warpgate_headers(&upstream),
                Vec::<String>::new(),
                "{headers:?}"
            );
        }
    }

    /// The same for `x-warpgate-authentication-type`, alone and alongside a
    /// claimed username.
    #[tokio::test]
    async fn an_anonymous_caller_cannot_claim_an_authentication_type_upstream() {
        for headers in [
            &[("X-Warpgate-Authentication-Type", "user")][..],
            &[("x-WARPGATE-authentication-TYPE", "user")],
            &[
                ("X-Warpgate-Authentication-Type", "user"),
                ("x-warpgate-authentication-type", "ticket"),
            ],
            &[("X-Warpgate-Authentication-Type", "user, ticket")],
            &[
                ("X-Warpgate-Username", "mallory"),
                ("X-Warpgate-Authentication-Type", "user"),
            ],
        ] {
            let upstream = upstream_for(None, headers).await;
            assert_eq!(
                warpgate_headers(&upstream),
                Vec::<String>::new(),
                "{headers:?}"
            );
        }
    }

    /// A logged-in visitor who sends someone else's name reaches the upstream
    /// as themselves, once: the claimed name and type are dropped, not
    /// appended next to the real ones.
    #[tokio::test]
    async fn a_logged_in_caller_cannot_claim_another_username_upstream() {
        let alice = SessionAuthorization::User {
            user_id: user_id_of("alice"),
            username: "alice".into(),
        };
        let upstream = upstream_for(
            Some(alice),
            &[
                ("X-Warpgate-Username", "bob"),
                ("x-WARPGATE-username", "mallory"),
                ("X-Warpgate-Authentication-Type", "ticket"),
            ],
        )
        .await;
        assert_eq!(header_values(&upstream, "x-warpgate-username"), ["alice"]);
        assert_eq!(
            header_values(&upstream, "x-warpgate-authentication-type"),
            ["user"]
        );
    }

    /// A real user or a real ticket still goes upstream under its name.
    #[tokio::test]
    async fn a_real_user_or_ticket_still_sends_identity_headers() {
        let user = SessionAuthorization::User {
            user_id: user_id_of("alice"),
            username: "alice".into(),
        };
        let ticket = SessionAuthorization::Ticket {
            user_id: user_id_of("bob"),
            username: "bob".into(),
            target_id: TARGET,
            ticket_id: Some(Uuid::from_u128(3)),
        };
        assert_eq!(
            identity_headers(&user).await,
            (Some("alice".into()), Some("user".into()))
        );
        assert_eq!(
            identity_headers(&ticket).await,
            (Some("bob".into()), Some("ticket".into()))
        );
    }

    /// A request authorized by a ticket for `ticket_target`, on the session
    /// `TicketMiddleware` leaves it on: a header-borne ticket on a temporary
    /// session marked `TemporaryTicketSession`, a query ticket on the cookie
    /// session.
    fn ticket_request(ticket_target: Uuid, from_header: bool) -> Request {
        let session = Session::default();
        session.set_auth(SessionAuthorization::Ticket {
            user_id: user_id_of("alice"),
            username: "alice".into(),
            target_id: ticket_target,
            ticket_id: Some(TICKET),
        });
        let mut req = Request::builder().finish();
        req.extensions_mut().insert(session);
        if from_header {
            req.set_data(TemporaryTicketSession);
        }
        req
    }

    /// The ticket key of the session a request ends up on.
    fn session_key(req: &Request) -> Option<(Uuid, Uuid, Option<Uuid>)> {
        let session = req.extensions().get::<Session>().expect("a session");
        ticket_session_key(req, session)
    }

    /// A ticket for the public target, from a header or from the query, goes
    /// upstream as its user with authentication type `ticket`, once, and the
    /// catchall gets a Ticket for that user on the target, carrying the
    /// ticket's id.
    #[tokio::test]
    async fn a_ticket_for_the_public_target_goes_upstream_as_its_user() {
        for from_header in [true, false] {
            let (req, auth) =
                onto_public_target_session(ticket_request(TARGET, from_header), TARGET);

            assert!(
                matches!(
                    &auth,
                    SessionAuthorization::Ticket {
                        user_id,
                        username,
                        target_id,
                        ticket_id,
                    } if *user_id == user_id_of("alice")
                        && username == "alice"
                        && *target_id == TARGET
                        && *ticket_id == Some(TICKET)
                ),
                "header: {from_header}: {auth:?}"
            );

            let upstream = upstream_headers_for_test(&req).await;
            assert_eq!(
                header_values(&upstream, "x-warpgate-username"),
                ["alice"],
                "header: {from_header}"
            );
            assert_eq!(
                header_values(&upstream, "x-warpgate-authentication-type"),
                ["ticket"],
                "header: {from_header}"
            );
        }
    }

    /// A header ticket stays on its own temporary session, keyed by the
    /// ticket, not on the shared `<public>` one; a query ticket stays on the
    /// cookie session, which has no ticket key.
    #[tokio::test]
    async fn a_ticket_for_the_public_target_keeps_its_own_session() {
        let (req, _) = onto_public_target_session(ticket_request(TARGET, true), TARGET);
        assert_eq!(
            session_key(&req),
            Some((user_id_of("alice"), TARGET, Some(TICKET)))
        );

        let (req, _) = onto_public_target_session(ticket_request(TARGET, false), TARGET);
        assert_eq!(session_key(&req), None);
    }

    /// A ticket issued for another target asserts no identity on a public
    /// target: it is served on the shared `<public>` session with no identity
    /// headers, from a header or from the query.
    #[tokio::test]
    async fn a_ticket_for_another_target_is_served_as_anonymous() {
        for from_header in [true, false] {
            let (req, auth) =
                onto_public_target_session(ticket_request(OTHER_TARGET, from_header), TARGET);

            assert!(auth.user_id().is_nil(), "header: {from_header}: {auth:?}");
            assert_eq!(
                session_key(&req),
                Some((Uuid::nil(), TARGET, None)),
                "header: {from_header}"
            );
            let upstream = upstream_headers_for_test(&req).await;
            assert_eq!(
                warpgate_headers(&upstream),
                Vec::<String>::new(),
                "header: {from_header}"
            );
        }
    }

    /// A ticket session for the nil user names no one: it is served on the
    /// shared `<public>` session, from a header or from the query.
    #[tokio::test]
    async fn a_ticket_session_that_names_no_one_is_served_as_anonymous() {
        for (user_id, username) in [(Uuid::nil(), "someone")] {
            let session = Session::default();
            session.set_auth(SessionAuthorization::Ticket {
                user_id,
                username: username.into(),
                target_id: TARGET,
                ticket_id: Some(TICKET),
            });
            let mut req = Request::builder().finish();
            req.extensions_mut().insert(session);

            let (req, auth) = onto_public_target_session(req, TARGET);

            assert!(auth.user_id().is_nil(), "{username}: {auth:?}");
            assert_eq!(
                session_key(&req),
                Some((Uuid::nil(), TARGET, None)),
                "{username}"
            );
        }
    }

    /// Through a cookie: a spent query ticket for the public target is
    /// proxied as its user on its own session, on every visit, and a ticket
    /// for another target is proxied as nobody on the shared public session.
    #[tokio::test]
    async fn a_query_ticket_cookie_reaches_a_public_target_as_its_user() {
        let cli = TestClient::new(app());

        let resp = cli
            .get(format!("/ticket-login/alice/{TARGET}"))
            .send()
            .await;
        resp.assert_status_is_ok();
        let cookie = cookie_pair(&resp).expect("the ticket sets a cookie");
        visit(
            &cli,
            &cookie,
            "alice/ticket on alice's own ticket session, visit 1",
        )
        .await;
        visit(
            &cli,
            &cookie,
            "alice/ticket on alice's own ticket session, visit 2",
        )
        .await;

        let resp = cli
            .get(format!("/ticket-login/bob/{OTHER_TARGET}"))
            .send()
            .await;
        resp.assert_status_is_ok();
        let cookie = cookie_pair(&resp).expect("the ticket sets a cookie");
        let resp = cli.get("/public").header("cookie", &cookie).send().await;
        resp.assert_status_is_ok();
        resp.assert_text("-/- on the shared public session, visit 1")
            .await;
    }
}

#[cfg(test)]
mod sign_in_completion_tests {
    //! A web sign-in completes on the request that submits its last factor.
    //! It is judged there by the user's current record: removed, or with
    //! allowed ranges that leave the request's address out, it is refused
    //! and leaves no live session behind.
    use poem::session::ServerSession;
    use poem::test::TestClient;
    use poem::web::Data;
    use poem::{Route, get, handler};
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, PaginatorTrait, QueryFilter};
    use warpgate_db_entities::UserSession;

    use super::*;
    use crate::test_db::{memory_db, services};

    const IP_HEADER: &str = "x-real-ip";

    /// Completes the sign-in of the user in the app's data, as the password,
    /// OTP and SSO steps do once their credentials are accepted.
    #[handler]
    async fn complete(
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        user: Data<&AuthStateUserInfo>,
    ) -> poem::Result<String> {
        authorize_session(req, ctx.0, user.0.clone()).await?;
        Ok(session
            .get_auth()
            .map_or_else(|| "nobody".into(), |auth| auth.username().to_owned()))
    }

    async fn alice(db: &DatabaseConnection, ranges: serde_json::Value) -> AuthStateUserInfo {
        let id = Uuid::new_v4();
        User::ActiveModel {
            id: Set(id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            creator_user_id: Set(None),
            allowed_ip_ranges: Set(ranges),
        }
        .insert(db)
        .await
        .unwrap();
        AuthStateUserInfo {
            id,
            username: "alice".into(),
        }
    }

    /// Marks the browser session as opened with a ticket.
    #[handler]
    fn as_ticket(session: &Session, user: Data<&AuthStateUserInfo>) {
        session.set_auth(SessionAuthorization::Ticket {
            user_id: user.id,
            username: user.username.clone(),
            target_id: Uuid::from_u128(7),
            ticket_id: Some(Uuid::from_u128(8)),
        });
    }

    /// The browser session's authorization kind and whether it carries an
    /// SSO stamp.
    #[handler]
    fn state(session: &Session) -> String {
        use crate::step_up::StepUpSessionExt;
        let kind = match session.get_auth() {
            Some(SessionAuthorization::User { .. }) => "user",
            Some(SessionAuthorization::Ticket { .. }) => "ticket",
            None => "none",
        };
        format!("{kind} sso={}", session.get_last_sso_at().is_some())
    }

    async fn app(db: &DatabaseConnection, user: AuthStateUserInfo) -> impl Endpoint {
        let services = services(db.clone()).await;
        services.config.lock().await.store.http.client_ip_header = Some(IP_HEADER.into());
        let ctx = UnauthenticatedRequestContext::new(services).await;
        let storage = SharedSessionStorage::new(db.clone());
        Route::new()
            .at("/as-ticket", get(as_ticket))
            .at("/state", get(state))
            .at("/complete", get(complete))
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

    #[tokio::test]
    async fn a_web_sign_in_completing_outside_the_users_ranges_is_refused() {
        let db = memory_db().await;
        // As the ranges stand once an administrator narrowed them during the
        // sign-in: its start was admitted from anywhere.
        let user = alice(&db, serde_json::json!(["10.0.0.0/8"])).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli
            .get("/complete")
            .header(IP_HEADER, "192.0.2.1")
            .send()
            .await;

        resp.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(open_sessions_of(&db, &user).await, 0);
    }

    #[tokio::test]
    async fn a_web_sign_in_completing_inside_the_users_ranges_is_admitted() {
        let db = memory_db().await;
        let user = alice(&db, serde_json::json!(["10.0.0.0/8"])).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli
            .get("/complete")
            .header(IP_HEADER, "10.1.2.3")
            .send()
            .await;

        let status = resp.0.status();
        let body = resp.0.into_body().into_string().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, "alice");
        assert_eq!(open_sessions_of(&db, &user).await, 1);
    }

    fn cookie_of(resp: &poem::test::TestResponse) -> String {
        resp.0
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(ToOwned::to_owned)
            .expect("a cookie")
    }

    /// A password, OTP, passkey or API sign-in completes through
    /// `authorize_session` alone: on a ticket session it is refused with 403
    /// before anything is written, and the session stays a ticket session.
    #[tokio::test]
    async fn a_sign_in_on_a_ticket_session_is_refused_and_it_stays_a_ticket() {
        let db = memory_db().await;
        let user = alice(&db, serde_json::Value::Null).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli.get("/as-ticket").send().await;
        resp.assert_status_is_ok();
        let cookie = cookie_of(&resp);

        let resp = cli
            .get("/complete")
            .header("cookie", &cookie)
            .header(IP_HEADER, "10.1.2.3")
            .send()
            .await;
        resp.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(open_sessions_of(&db, &user).await, 0);

        let resp = cli.get("/state").header("cookie", &cookie).send().await;
        resp.assert_text("ticket sso=false").await;
    }

    /// A sign-in that is not an SSO return never stamps the SSO clock.
    #[tokio::test]
    async fn a_sign_in_without_sso_upgrades_to_user_and_never_stamps_the_sso_clock() {
        let db = memory_db().await;
        let user = alice(&db, serde_json::Value::Null).await;
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli
            .get("/complete")
            .header(IP_HEADER, "10.1.2.3")
            .send()
            .await;
        resp.assert_status_is_ok();
        let cookie = cookie_of(&resp);

        let resp = cli.get("/state").header("cookie", &cookie).send().await;
        resp.assert_text("user sso=false").await;
    }

    #[tokio::test]
    async fn a_web_sign_in_of_a_deleted_user_is_refused() {
        let db = memory_db().await;
        let user = alice(&db, serde_json::Value::Null).await;
        User::Entity::delete_by_id(user.id).exec(&db).await.unwrap();
        let cli = TestClient::new(app(&db, user.clone()).await);

        let resp = cli
            .get("/complete")
            .header(IP_HEADER, "10.1.2.3")
            .send()
            .await;

        resp.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(open_sessions_of(&db, &user).await, 0);
    }
}
