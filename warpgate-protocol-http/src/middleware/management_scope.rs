use poem::error::NotFoundError;
use poem::http::{Method, StatusCode};
use poem::web::Data;
use poem::{Endpoint, FromRequest, IntoResponse, Middleware, Request, Response};
use tracing::warn;
use warpgate_common::{Target, TargetOptions, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::{PlainHttpListener, is_cluster_peer_request};

use super::mfa_enforcement::warpgate_surface_path;
use crate::app_names::{request_app_name, shows_itself_to};
use crate::catchall::{bound_to_host, get_target_by_request_host};
use crate::common::session_cookie_base_host;
use crate::proxy::host_is_within;

/// The sign-out that ends the whole sign-in (`crate::api::sign_out`), under
/// `/@warpgate`.
pub const SIGN_OUT_PATH: &str = "/api/auth/sign-out";

/// Whether this is the sign-out at [`SIGN_OUT_PATH`]. POST only: any page can
/// cause a GET.
pub fn is_sign_out_route(method: &Method, path: &str) -> bool {
    method == Method::POST && warpgate_surface_path(path) == Some(SIGN_OUT_PATH)
}

/// Whether `method` and `path` are part of signing in or out: the gateway
/// shell and its assets (the login page is a route inside the shell), the
/// login steps, the browser's own login state, SSO start, return and logout,
/// `info` for the login page, and the custom logo the login page shows.
///
/// This set has two users, each through its own function so either can
/// change without the other: [`is_origin_checked_route`] (the origin check)
/// and [`is_served_on_bound_host`] (what a host bound to an HTTP target
/// serves).
///
/// Paths are matched exactly; a dot or empty segment, or an escape in an
/// asset path, is never part of the login flow.
fn is_login_flow_route(method: &Method, path: &str) -> bool {
    let Some(path) = warpgate_surface_path(path) else {
        return false;
    };
    if path.is_empty() || path == "/" {
        return method == Method::GET;
    }
    if path
        .split('/')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return false;
    }
    if path.starts_with("/assets/") {
        return method == Method::GET && !path.contains('%');
    }
    if let Some(name) = path
        .strip_prefix("/api/sso/providers/")
        .and_then(|rest| rest.strip_suffix("/start"))
    {
        return method == Method::GET && !name.contains('/');
    }
    match path {
        "/api/info" | "/api/logo" | "/api/sso/providers" | "/api/sso/auto-start" => {
            method == Method::GET
        }
        "/api/auth/login" | "/api/auth/otp" | "/api/auth/logout" | "/api/sso/logout"
        | SIGN_OUT_PATH => method == Method::POST,
        // The browser's own login only; `/api/auth/state/:id` and its
        // approve and reject routes act on someone else's.
        "/api/auth/state" => method == Method::GET || method == Method::DELETE,
        // GET for the query response mode, POST for form_post.
        "/api/sso/return" => method == Method::GET || method == Method::POST,
        _ => false,
    }
}

/// Whether a state-changing request to this route must come from Warpgate's
/// own origin (`OriginCheckMiddleware`): the whole login flow, sign-out
/// included ([`is_login_flow_route`]). Kept apart from
/// [`is_served_on_bound_host`] so that narrowing what bound hosts serve never
/// drops the origin check on a sign-in or sign-out route.
pub fn is_origin_checked_route(method: &Method, path: &str) -> bool {
    is_login_flow_route(method, path)
}

/// Whether a host bound to an HTTP target still serves this route of
/// Warpgate's own and honours a session or token on it
/// ([`credentials_refused_on_bound_host`]). That host serves the target's
/// own pages, which share its origin, so it serves only what neither reads
/// nor changes the user's sign-in: the gateway's assets (GET), and the
/// sign-out, which on a target-host session ends that browser session alone.
/// Everything else (the login page, the login steps, the SSO return, `info`,
/// the user API and the admin API) is only usable on other hosts; a visitor
/// without a session is sent to the control-plane host to sign in
/// (`common::login_redirect`), and the identity provider returns there.
///
/// The handoff's begin and redeem routes (`crate::handoff`, GET) are served
/// too: they are how a browser gets a session on this host.
///
/// The sign-out of the whole sign-in ([`is_sign_out_route`]) is not in this
/// list, because it depends on the target: [`serves_sign_out`].
pub fn is_served_on_bound_host(method: &Method, path: &str) -> bool {
    if method == Method::GET
        && matches!(
            warpgate_surface_path(path),
            Some(crate::handoff::BEGIN_PATH | crate::handoff::REDEEM_PATH)
        )
    {
        return true;
    }
    is_login_flow_route(method, path)
        && warpgate_surface_path(path)
            .is_some_and(|path| path.starts_with("/assets/") || path == "/api/auth/logout")
}

/// The page a browser returns to after signing out on `target`'s own host,
/// when the target may sign its user out as a whole (`sign_out_return`).
pub fn sign_out_return_of(target: &Target) -> Option<&str> {
    match &target.options {
        TargetOptions::Http(options) => options.sign_out_return_path(),
        _ => None,
    }
}

/// Whether the host bound to `target` serves [`is_sign_out_route`] to this
/// request: the target has the option on, and the answer gives away no app
/// name the visitor may not know ([`shows_itself_to`]).
async fn serves_sign_out(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
    target: &Target,
) -> bool {
    sign_out_return_of(target).is_some() && shows_itself_to(ctx, req, target).await
}

/// The HTTP target bound to the request's host, if any, resolved as the
/// catchall resolves it: the trusted Host (or X-Forwarded-Host), port
/// included, looked up with `get_target_by_request_host` and compared with
/// [`bound_to_host`]. A cluster peer's forwarded request is
/// never treated as on a bound host.
pub async fn target_bound_to_request_host(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> Result<Option<Target>, WarpgateError> {
    if is_cluster_peer_request(req) {
        return Ok(None);
    }
    let Some(host) = ctx.trusted_host_header(req) else {
        return Ok(None);
    };
    target_bound_to_host(ctx, req, &host).await
}

/// The HTTP target bound to `host`, the request's trusted Host header. On an
/// app's name ([`crate::app_names`]) a refused binding (a hostname two targets
/// share, say) is no binding: its error would show that the name is in use,
/// and such a name is closed as an unknown one is.
pub(crate) async fn target_bound_to_host(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
    host: &str,
) -> Result<Option<Target>, WarpgateError> {
    match get_target_by_request_host(ctx.services(), host).await {
        Err(WarpgateError::InconsistentState(reason))
            if request_app_name(ctx, req).await.is_some() =>
        {
            warn!(%reason, "A target's host binding is refused; answering as for a name nothing is bound to");
            Ok(None)
        }
        found => Ok(found?.filter(|target| bound_to_host(target, host))),
    }
}

/// The hostname of a Host header value (a bracketed IPv6 literal keeps its
/// brackets), or `None` when the value is not a plain `host[:port]`
/// authority: userinfo, an empty value or a port that is not all digits.
pub(crate) fn request_hostname(host: &str) -> Option<&str> {
    if host.contains('@') {
        return None;
    }
    let authority = host.parse::<poem::http::uri::Authority>().ok()?;
    let name = host.get(..authority.host().len())?;
    let port = host.strip_prefix(name)?;
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|port| port.bytes().all(|byte| byte.is_ascii_digit()));
    // An empty label ("a..b", two trailing dots) is not a hostname; one
    // trailing dot is accepted. A bracketed IPv6 literal has no labels.
    let labels_ok = name.starts_with('[')
        || name
            .strip_suffix('.')
            .unwrap_or(name)
            .split('.')
            .all(|label| !label.is_empty());
    (port_ok && labels_ok && !name.is_empty()).then_some(name)
}

/// Whether `host` (a Host header value) names `name`, a configured
/// hostname: ASCII case ignored, one trailing dot ignored, any port accepted
/// (the host is what identifies the control plane; a proxy may change the
/// port). A value that is not a plain `host[:port]` ([`request_hostname`])
/// never matches.
pub(crate) fn host_names(host: &str, name: &str) -> bool {
    let Some(hostname) = request_hostname(host) else {
        return false;
    };
    let strip = |value: &str| value.strip_suffix('.').unwrap_or(value).to_owned();
    strip(hostname).eq_ignore_ascii_case(&strip(name))
}

/// Whether Warpgate's own routes are served on this request's host at all.
/// Only a host under the session cookie's base host
/// ([`session_cookie_base_host`]: the host itself or a subdomain, whole DNS
/// labels, case and port ignored) that is neither the configured external
/// host (`external_host`, or the HTTP listener's own `http.external_host`) nor
/// bound to an HTTP target (which then serves only
/// [`is_served_on_bound_host`]; an app's name nothing is bound to,
/// [`crate::app_names`], counts as bound) is not served, nor is a Host that is not a
/// plain `host[:port]` ([`request_hostname`]); a request with no usable
/// Host at all, under a base host, is not served either (fail closed). Any other host (an IP literal,
/// loopback, a bare name such as a readiness probe's, a name outside the base
/// host) is as it was before this check.
///
/// Not applied to a cluster peer's forwarded request (scoped on the node the
/// client reached), to a plain-HTTP loopback listener (its own host check,
/// `LoopbackHostMiddleware`, runs before this), to the status-only liveness
/// route, or when no external host is configured (there is no base host).
async fn host_is_served(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> Result<bool, WarpgateError> {
    let path = req.original_uri().path();
    if is_cluster_peer_request(req)
        || warpgate_surface_path(path).is_none()
        || req.data::<PlainHttpListener>().is_some_and(|l| l.0)
        || warpgate_surface_path(path) == Some("/api/health")
    {
        return Ok(true);
    }
    host_in_scope(ctx, req).await
}

/// Whether the request's host is a host under the session cookie base host
/// that is neither the control plane nor bound to an HTTP target nor an app's
/// name ([`crate::app_names`]), and so
/// serves none of Warpgate's pages ([`host_is_served`] answering `false`
/// for a host that [`request_hostname`] accepts). A request with no usable
/// Host, a cluster peer's forwarded request, a plain-HTTP loopback
/// listener's, an IP literal, a name outside the base host, and a host
/// that cannot be resolved are not.
pub(crate) async fn is_unbound_host(ctx: &UnauthenticatedRequestContext, req: &Request) -> bool {
    if is_cluster_peer_request(req) || req.data::<PlainHttpListener>().is_some_and(|l| l.0) {
        return false;
    }
    let Some(host) = ctx.trusted_host_header(req) else {
        return false;
    };
    if request_hostname(&host).is_none() {
        return false;
    }
    host_in_scope(ctx, req).await.is_ok_and(|served| !served)
}

/// The host part of [`host_is_served`], for any route.
async fn host_in_scope(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> Result<bool, WarpgateError> {
    let (base_host, control_plane_hosts) = {
        let config = ctx.services().config.lock().await;
        (
            session_cookie_base_host(&config).await,
            [config.external_host_name(), config.control_plane_host()],
        )
    };
    let Some(base_host) = base_host else {
        return Ok(true);
    };
    // With a base host but no usable host, nothing can place the request
    // outside the base host: not served.
    let Some(host) = ctx.trusted_host_header(req) else {
        return Ok(false);
    };
    // A Host that is not a plain `host[:port]` cannot be placed outside the
    // base host, so it is not served.
    let Some(hostname) = request_hostname(&host) else {
        return Ok(false);
    };
    if is_ip_literal(hostname) || !host_is_within(hostname, &base_host) {
        return Ok(true);
    }
    if control_plane_hosts
        .iter()
        .flatten()
        .any(|name| host_names(&host, name))
    {
        return Ok(true);
    }
    Ok(target_bound_to_request_host(ctx, req).await?.is_some()
        || request_app_name(ctx, req).await.is_some())
}

/// Whether a Host header value is an IP address (bracketed IPv6 included),
/// with or without a port.
fn is_ip_literal(host: &str) -> bool {
    host.parse::<poem::http::uri::Authority>()
        .is_ok_and(|authority| {
            authority
                .host()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok()
        })
}

/// Whether a route of Warpgate's own on this request's host is out of scope:
/// the host is bound to an HTTP target and the route is not one it serves
/// ([`is_served_on_bound_host`], [`serves_sign_out`]). An app's name nothing
/// is bound to ([`crate::app_names`]) counts as bound here. A cluster peer's forwarded
/// request was scoped on the node the client reached.
async fn out_of_scope(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> Result<bool, WarpgateError> {
    let path = req.original_uri().path();
    if is_cluster_peer_request(req)
        || warpgate_surface_path(path).is_none()
        || is_served_on_bound_host(req.method(), path)
    {
        return Ok(false);
    }
    match target_bound_to_request_host(ctx, req).await? {
        Some(target) => Ok(
            !(is_sign_out_route(req.method(), path) && serves_sign_out(ctx, req, &target).await)
        ),
        None => Ok(request_app_name(ctx, req).await.is_some()),
    }
}

/// Whether the session or token a request to Warpgate's own routes carries
/// must not count, because its host is bound to an HTTP target and the route
/// is not one it serves ([`is_served_on_bound_host`]).
///
/// This is upstream's session restriction on hosts other than the control
/// plane (`inject_request_authorization`), extended: a bound host serves the
/// target's own pages, which share its origin, so there it applies with or
/// without `external_host`, and to API tokens as well as the session. A
/// cluster peer's forwarded request was scoped on the node the client
/// reached.
pub async fn credentials_refused_on_bound_host(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> bool {
    out_of_scope(ctx, req).await.unwrap_or_else(|error| {
        // Decides whether credentials count, so it must not fail open.
        warn!(%error, "Could not resolve the request host to a target; treating it as bound");
        true
    })
}

/// Hides Warpgate's own management surface on hosts under the session cookie
/// base host that are neither the external host nor bound to an HTTP target
/// ([`host_is_served`]): every route under `/@warpgate` and `/_warpgate`
/// answers 404 there.
///
/// On hosts bound to an HTTP target, every route under `/@warpgate` and
/// `/_warpgate` that such a host does not serve ([`is_served_on_bound_host`])
/// answers 404, whatever the
/// request's credentials, as if it were not mounted. If the host cannot be
/// resolved, those routes answer 503 rather than being served.
///
/// An unknown app name ([`crate::app_names`]) is scoped as a bound host, the
/// liveness route included, so that it does not show itself. What is left
/// is answered by [`crate::app_names::private_app_routes`].
///
/// Stricter than upstream, which on such a host (when it is not the control
/// plane) only ignores the session and still serves the routes, 401 where a
/// login is needed: here a bound host shows none of the admin or user API,
/// not even that it exists.
#[derive(Clone)]
pub struct ManagementScopeMiddleware;

impl<E: Endpoint> Middleware<E> for ManagementScopeMiddleware {
    type Output = ManagementScopeEndpoint<E>;

    fn transform(&self, inner: E) -> Self::Output {
        ManagementScopeEndpoint { inner }
    }
}

pub struct ManagementScopeEndpoint<E: Endpoint> {
    inner: E,
}

impl<E: Endpoint> Endpoint for ManagementScopeEndpoint<E> {
    type Output = Response;

    async fn call(&self, req: Request) -> poem::Result<Self::Output> {
        let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req).await?;
        match host_is_served(&ctx, &req).await {
            Ok(true) => {}
            Ok(false) => return Err(NotFoundError.into()),
            Err(error) => {
                warn!(%error, "Could not resolve the request host to a target; refusing a management route");
                return Err(poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
            }
        }
        match out_of_scope(&ctx, &req).await {
            Ok(false) => {}
            Ok(true) => return Err(NotFoundError.into()),
            Err(error) => {
                warn!(%error, "Could not resolve the request host to a target; refusing a management route");
                return Err(poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
            }
        }
        Ok(self.inner.call(req).await?.into_response())
    }
}

#[cfg(test)]
mod tests {
    use poem::endpoint::make_sync;
    use poem::{EndpointExt, Route};
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait};
    use uuid::Uuid;
    use warpgate_common::{NodeId, TargetId};
    use warpgate_common_http::{ClusterPeer, PlainHttpListener};
    use warpgate_db_entities::Target;

    use super::*;

    const TARGET_HOST: &str = "vm.example.test:8443";
    const MAIN_HOST: &str = "warpgate.example.test";
    const OTHER_HOST: &str = "node.example.test:8888";

    #[test]
    fn login_flow_route_allowlist() {
        for prefix in ["/@warpgate", "/_warpgate"] {
            for (method, path, allowed) in [
                // Shell and assets
                (Method::GET, "", true),
                (Method::GET, "/", true),
                (Method::GET, "/assets/index-abc123.js", true),
                (Method::POST, "/assets/index-abc123.js", false),
                // Login flow
                (Method::GET, "/api/info", true),
                // The custom logo on the login page
                (Method::GET, "/api/logo", true),
                (Method::POST, "/api/auth/login", true),
                (Method::POST, "/api/auth/otp", true),
                (Method::POST, "/api/auth/logout", true),
                (Method::POST, "/api/auth/sign-out", true),
                (Method::GET, "/api/auth/sign-out", false),
                (Method::POST, "/api/auth/sign-out/", false),
                (Method::GET, "/api/auth/state", true),
                (Method::DELETE, "/api/auth/state", true),
                (Method::GET, "/api/sso/providers", true),
                (Method::GET, "/api/sso/providers/corp-idp/start", true),
                (Method::GET, "/api/sso/auto-start", true),
                (Method::GET, "/api/sso/return", true),
                (Method::POST, "/api/sso/return", true),
                (Method::POST, "/api/sso/logout", true),
                (Method::GET, "/api/sso/logout", false),
                // Wrong methods on login routes
                (Method::POST, "/api/info", false),
                (Method::POST, "/api/logo", false),
                (Method::DELETE, "/api/logo", false),
                (Method::GET, "/api/auth/login", false),
                (Method::PUT, "/api/auth/state", false),
                (Method::POST, "/api/sso/providers/corp-idp/start", false),
                // Forced MFA enrolment is served on the main host only
                (Method::POST, "/api/profile/credentials/otp", false),
                // The rest of the user API
                (Method::POST, "/api/dismiss-tutorial", false),
                (Method::GET, "/api/auth/web-auth-requests", false),
                (Method::GET, "/api/auth/web-auth-requests/stream", false),
                (Method::GET, "/api/sso/kubernetes-configs", false),
                (Method::GET, "/api/targets", false),
                (Method::GET, "/api/profile/credentials", false),
                (Method::POST, "/api/profile/credentials/password", false),
                (Method::POST, "/api/profile/credentials/public-keys", false),
                (Method::DELETE, "/api/profile/credentials/otp/x", false),
                (Method::POST, "/api/profile/credentials/certificates", false),
                (Method::GET, "/api/profile/api-tokens", false),
                (Method::POST, "/api/profile/api-tokens", false),
                (Method::GET, "/api/ticket-request-targets", false),
                (Method::POST, "/api/ticket-requests", false),
                (Method::POST, "/api/ticket-requests/x/activate", false),
                (Method::GET, "/api/my-tickets", false),
                (Method::POST, "/api/web-ssh/sessions", false),
                (Method::GET, "/api/web-ssh/sessions/x/stream", false),
                (Method::POST, "/api/web-desktop/sessions", false),
                (Method::GET, "/api/web-desktop/sessions/x/stream", false),
                (Method::GET, "/api/playground", false),
                (Method::GET, "/api/openapi.json", false),
                // Admin shell and API
                (Method::GET, "/admin", false),
                (Method::GET, "/admin/api/users", false),
                (Method::POST, "/admin/api/targets", false),
                (Method::GET, "/admin/api/playground", false),
                // Path shapes that are never the login flow
                (Method::GET, "/api/info/", false),
                (Method::GET, "/api/logo/", false),
                (Method::GET, "/api//info", false),
                (Method::GET, "/assets/../admin/api/users", false),
                (Method::GET, "/assets/./index.js", false),
                (Method::GET, "/assets/%2e%2e/admin/api/users", false),
                (Method::GET, "/api/sso/providers//start", false),
                (Method::GET, "/api/sso/providers/a/b/start", false),
            ] {
                let path = format!("{prefix}{path}");
                assert_eq!(
                    is_login_flow_route(&method, &path),
                    allowed,
                    "{method} {path}"
                );
                // The origin check still covers the whole login flow.
                assert_eq!(
                    is_origin_checked_route(&method, &path),
                    allowed,
                    "{method} {path}"
                );
            }
        }
        // Proxied target paths are not management routes at all.
        assert!(!is_login_flow_route(&Method::GET, "/api/info"));
    }

    /// A bound host serves the gateway's assets, the handoff's begin and
    /// redeem routes and host-local sign-out, and nothing that reads or
    /// changes the sign-in; not the SSO return either.
    #[test]
    fn bound_host_serves_only_assets_handoff_and_logout() {
        for prefix in ["/@warpgate", "/_warpgate"] {
            for (method, path, served) in [
                // The handoff's begin and redeem routes, GET only; never
                // its start
                (Method::GET, "/handoff/begin", true),
                (Method::POST, "/handoff/begin", false),
                (Method::GET, "/handoff/begin/", false),
                (Method::GET, "/handoff", true),
                (Method::POST, "/handoff", false),
                (Method::GET, "/handoff/", false),
                (Method::GET, "/handoff/start", false),
                // Host-local sign-out, POST only
                (Method::POST, "/api/auth/logout", true),
                (Method::GET, "/api/auth/logout", false),
                // Only with the target's option: see
                // `the_whole_sign_out_is_served_on_a_bound_host_with_the_option`
                (Method::POST, "/api/auth/sign-out", false),
                (Method::GET, "/api/auth/sign-out", false),
                (Method::GET, "/assets/index-abc123.js", true),
                (Method::GET, "/assets/embed/index.css", true),
                // No sign-in starts here, so no SSO return comes back here
                (Method::GET, "/api/sso/return", false),
                (Method::POST, "/api/sso/return", false),
                // The login page and everything it calls
                (Method::GET, "", false),
                (Method::GET, "/", false),
                (Method::GET, "/api/info", false),
                (Method::GET, "/api/logo", false),
                (Method::POST, "/api/auth/login", false),
                (Method::POST, "/api/auth/otp", false),
                (Method::GET, "/api/auth/state", false),
                (Method::DELETE, "/api/auth/state", false),
                (Method::GET, "/api/sso/providers", false),
                (Method::GET, "/api/sso/providers/corp-idp/start", false),
                (Method::GET, "/api/sso/auto-start", false),
                (Method::POST, "/api/sso/logout", false),
                // Path shapes and methods the login flow refuses stay refused
                (Method::POST, "/assets/index-abc123.js", false),
                (Method::GET, "/assets/../api/info", false),
                (Method::GET, "/assets/%2e%2e/api/info", false),
                (Method::GET, "/assets", false),
                (Method::GET, "/api/sso/return/", false),
                (Method::PUT, "/api/sso/return", false),
                (Method::GET, "/admin/api/users", false),
            ] {
                let path = format!("{prefix}{path}");
                assert_eq!(
                    is_served_on_bound_host(&method, &path),
                    served,
                    "{method} {path}"
                );
            }
        }
        // A target's own paths are not Warpgate's at all.
        assert!(!is_served_on_bound_host(&Method::GET, "/assets/app.js"));
        assert!(!is_served_on_bound_host(&Method::GET, "/api/sso/return"));
        assert!(!is_served_on_bound_host(&Method::GET, "/handoff"));
        assert!(!is_served_on_bound_host(&Method::GET, "/handoff/begin"));
    }

    /// Every sign-out route is origin-checked, only as POST (a GET can be
    /// triggered by any page). Every bound host serves only its own sign-out.
    #[test]
    fn sign_out_is_post_only_and_origin_checked() {
        for prefix in ["/@warpgate", "/_warpgate"] {
            for route in ["/api/auth/logout", "/api/sso/logout", SIGN_OUT_PATH] {
                let path = format!("{prefix}{route}");
                assert!(is_origin_checked_route(&Method::POST, &path), "{path}");
                assert_eq!(
                    is_served_on_bound_host(&Method::POST, &path),
                    route == "/api/auth/logout",
                    "{path}"
                );
                assert!(!is_origin_checked_route(&Method::GET, &path), "{path}");
                assert!(!is_served_on_bound_host(&Method::GET, &path), "{path}");
            }
        }
    }

    #[test]
    fn auth_state_by_id_is_not_login_flow() {
        let state = "/@warpgate/api/auth/state/123e4567-e89b-12d3-a456-426614174000";
        for (method, suffix) in [
            (Method::GET, ""),
            (Method::POST, "/approve"),
            (Method::POST, "/reject"),
        ] {
            let path = format!("{state}{suffix}");
            assert!(!is_login_flow_route(&method, &path), "{method} {path}");
        }
    }

    async fn bind_target(db: &DatabaseConnection, external_host: &str) {
        bind_target_with(db, external_host, None).await;
    }

    async fn bind_target_with(
        db: &DatabaseConnection,
        external_host: &str,
        sign_out_return: Option<&str>,
    ) {
        let id = TargetId(Uuid::new_v4());
        Target::Entity::insert(Target::ActiveModel {
            id: Set(id),
            name: Set(format!("target-{}", id.0)),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {
                    "url": "http://127.0.0.1:1",
                    "external_host": external_host,
                    "sign_out_return": sign_out_return,
                }
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
    }

    /// A request context over a database with one HTTP target bound to
    /// [`TARGET_HOST`].
    async fn context(
        trust_x_forwarded: bool,
    ) -> (UnauthenticatedRequestContext, DatabaseConnection) {
        let db = crate::test_db::memory_db().await;
        bind_target(&db, TARGET_HOST).await;
        let services = crate::test_db::services(db.clone()).await;
        services
            .config
            .lock()
            .await
            .store
            .http
            .trust_x_forwarded_headers = trust_x_forwarded;
        (UnauthenticatedRequestContext::new(services).await, db)
    }

    const ADMIN_API: [(Method, &str); 3] = [
        (Method::GET, "/@warpgate/admin/api/users"),
        (Method::POST, "/@warpgate/admin/api/targets"),
        (Method::GET, "/@warpgate/admin"),
    ];

    const USER_API: [(Method, &str); 6] = [
        (Method::GET, "/@warpgate/api/targets"),
        (Method::POST, "/@warpgate/api/profile/api-tokens"),
        (Method::POST, "/@warpgate/api/profile/credentials/otp"),
        (Method::POST, "/@warpgate/api/ticket-requests"),
        (Method::GET, "/@warpgate/api/web-ssh/sessions/x/stream"),
        (Method::POST, "/@warpgate/api/auth/state/x/approve"),
    ];

    /// What a bound host serves.
    const BOUND_HOST_SERVED: [(Method, &str); 7] = [
        (Method::GET, "/@warpgate/handoff/begin"),
        (Method::GET, "/@warpgate/handoff"),
        (Method::GET, "/_warpgate/handoff"),
        (Method::GET, "/@warpgate/assets/index.js"),
        (Method::GET, "/_warpgate/assets/index.js"),
        (Method::POST, "/@warpgate/api/auth/logout"),
        (Method::POST, "/_warpgate/api/auth/logout"),
    ];

    /// The rest of the login flow: served on every other host, on none bound
    /// to a target.
    const SIGN_IN: [(Method, &str); 14] = [
        (Method::GET, "/@warpgate/handoff/start"),
        (Method::GET, "/@warpgate"),
        (Method::GET, "/@warpgate/api/info"),
        (Method::GET, "/_warpgate/api/info"),
        (Method::POST, "/@warpgate/api/auth/login"),
        (Method::POST, "/@warpgate/api/auth/otp"),
        (Method::GET, "/@warpgate/api/sso/return"),
        (Method::POST, "/@warpgate/api/sso/return"),
        (Method::GET, "/@warpgate/api/auth/state"),
        (Method::GET, "/@warpgate/api/sso/providers"),
        (Method::GET, "/@warpgate/api/sso/providers/corp-idp/start"),
        (Method::GET, "/@warpgate/api/sso/auto-start"),
        (Method::POST, "/@warpgate/api/sso/logout"),
        // This target does not have the option that serves it.
        (Method::POST, "/@warpgate/api/auth/sign-out"),
    ];

    /// Builds a request as the server does (poem's `TestClient` leaves
    /// `original_uri` at `/` whatever the URI, and the rule reads
    /// `original_uri`) and asks whether its credentials are refused.
    async fn refused(
        ctx: &UnauthenticatedRequestContext,
        method: &Method,
        path: &str,
        headers: &[(&str, &str)],
    ) -> bool {
        let req = scoped_request(method, path, headers);
        credentials_refused_on_bound_host(ctx, &req).await
    }

    /// A request built as the server builds it (poem's `TestClient` leaves
    /// `original_uri` at `/` whatever the URI, and the scope reads
    /// `original_uri`).
    fn scoped_request(method: &Method, path: &str, headers: &[(&str, &str)]) -> Request {
        let mut builder = poem::http::Request::builder()
            .method(method.clone())
            .uri(path);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (parts, ()) = builder.body(()).unwrap().into_parts();
        let req = Request::from_parts(
            poem::RequestParts::from((
                parts,
                poem::web::LocalAddr::default(),
                poem::web::RemoteAddr::default(),
                poem::http::uri::Scheme::HTTP,
            )),
            poem::Body::empty(),
        );
        // Positive control: the path under test is the one the rule reads.
        assert_eq!(req.original_uri().to_string(), path);
        req
    }

    #[tokio::test]
    async fn target_host_refuses_credentials_on_admin_and_user_api() {
        let (ctx, _db) = context(false).await;
        for (method, path) in ADMIN_API.into_iter().chain(USER_API) {
            assert!(
                refused(&ctx, &method, path, &[("host", TARGET_HOST)]).await,
                "{method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn target_host_accepts_credentials_on_assets_handoff_and_sign_out_only() {
        let (ctx, _db) = context(false).await;
        for (method, path) in BOUND_HOST_SERVED {
            assert!(
                !refused(&ctx, &method, path, &[("host", TARGET_HOST)]).await,
                "{method} {path}"
            );
        }
        // A page on the bound host cannot read who is signed in, sign the
        // browser out, or sign it in as someone else.
        for (method, path) in SIGN_IN {
            assert!(
                refused(&ctx, &method, path, &[("host", TARGET_HOST)]).await,
                "{method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn other_hosts_accept_credentials_on_every_route() {
        let (ctx, _db) = context(false).await;
        for host in [MAIN_HOST, OTHER_HOST, "localhost:8888", "127.0.0.1"] {
            for (method, path) in ADMIN_API
                .into_iter()
                .chain(USER_API)
                .chain(BOUND_HOST_SERVED)
                .chain(SIGN_IN)
            {
                assert!(
                    !refused(&ctx, &method, path, &[("host", host)]).await,
                    "{method} {path} on {host}"
                );
            }
        }
    }

    #[tokio::test]
    async fn proxied_paths_are_not_warpgate_routes() {
        let (ctx, _db) = context(false).await;
        assert!(!refused(&ctx, &Method::POST, "/api/users", &[("host", TARGET_HOST)]).await);
    }

    /// A cluster peer, identified by the acceptor's mTLS check (the
    /// `ClusterPeer` extension), forwards a request the node the client
    /// reached has already scoped; a plain request on the same host is scoped.
    #[tokio::test]
    async fn cluster_peer_is_not_scoped() {
        let (ctx, _db) = context(false).await;
        let request = |from_peer: bool| {
            // Built as the server builds it: the scope reads `original_uri`.
            let mut req = scoped_request(
                &Method::GET,
                "/@warpgate/admin/api/users",
                &[("host", TARGET_HOST)],
            );
            if from_peer {
                req.extensions_mut().insert(ClusterPeer {
                    node_id: NodeId(Uuid::new_v4()),
                });
            }
            req
        };
        assert!(!credentials_refused_on_bound_host(&ctx, &request(true)).await);
        assert!(credentials_refused_on_bound_host(&ctx, &request(false)).await);
    }

    #[tokio::test]
    async fn target_lookup_error_fails_closed() {
        let (ctx, db) = context(false).await;
        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        let admin = "/@warpgate/admin/api/users";
        let login = "/@warpgate/api/auth/login";
        let asset = "/@warpgate/assets/index.js";
        for host in [TARGET_HOST, MAIN_HOST] {
            for (method, path) in [(Method::GET, admin), (Method::POST, login)] {
                assert!(
                    refused(&ctx, &method, path, &[("host", host)]).await,
                    "{method} {path} on {host}"
                );
            }
            // What every host serves does not depend on the lookup.
            assert!(
                !refused(&ctx, &Method::GET, asset, &[("host", host)]).await,
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn binding_matches_catchall_host_resolution() {
        let admin = "/@warpgate/admin/api/users";
        let forwarded_to_target = [("host", MAIN_HOST), ("x-forwarded-host", TARGET_HOST)];
        let forwarded_to_main = [("host", TARGET_HOST), ("x-forwarded-host", MAIN_HOST)];

        // The port is part of the binding, as in the catchall.
        let (ctx, _db) = context(false).await;
        for (host, expected) in [
            ("vm.example.test", false),
            ("vm.example.test:9443", false),
            (TARGET_HOST, true),
        ] {
            assert_eq!(
                refused(&ctx, &Method::GET, admin, &[("host", host)]).await,
                expected,
                "{host}"
            );
        }
        // X-Forwarded-Host is ignored unless it is trusted ...
        assert!(!refused(&ctx, &Method::GET, admin, &forwarded_to_target).await);

        // ... and takes precedence over Host when it is.
        let (ctx, _db) = context(true).await;
        assert!(refused(&ctx, &Method::GET, admin, &forwarded_to_target).await);
        assert!(!refused(&ctx, &Method::GET, admin, &forwarded_to_main).await);
    }

    #[tokio::test]
    async fn binding_agrees_with_served_on_host() {
        // A host is bound exactly where the catchall serves the bound target:
        // its port included, in any letter case.
        let (ctx, _db) = context(false).await;
        let admin = "/@warpgate/admin/api/users";
        for (host, bound) in [
            (TARGET_HOST, true),
            ("VM.example.test:8443", true),
            ("vm.example.test", false),
            ("vm.example.test:9443", false),
            ("vm.example.test:8443.", false),
        ] {
            assert_eq!(
                refused(&ctx, &Method::GET, admin, &[("host", host)]).await,
                bound,
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn bound_target_is_resolved_from_the_trusted_host() {
        let (ctx, _db) = context(false).await;
        let bound = |headers: &'static [(&'static str, &'static str)], peer: bool| {
            let mut req = scoped_request(&Method::GET, "/app", headers);
            if peer {
                req.extensions_mut().insert(ClusterPeer {
                    node_id: NodeId(Uuid::new_v4()),
                });
            }
            let ctx = &ctx;
            async move {
                target_bound_to_request_host(ctx, &req)
                    .await
                    .unwrap()
                    .is_some()
            }
        };
        assert!(bound(&[("host", TARGET_HOST)], false).await);
        assert!(!bound(&[("host", TARGET_HOST)], true).await);
        assert!(!bound(&[("host", MAIN_HOST)], false).await);
        assert!(!bound(&[("host", "vm.example.test")], false).await);
        assert!(
            !bound(
                &[("host", MAIN_HOST), ("x-forwarded-host", TARGET_HOST)],
                false
            )
            .await
        );
    }

    const NAVIGATION: [(&str, &str); 2] = [
        ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ("sec-fetch-mode", "navigate"),
    ];

    /// The login redirect for an unauthenticated request, as `page_auth`
    /// sends it: its status and `Location`.
    async fn login_redirect_for(
        ctx: &UnauthenticatedRequestContext,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Option<String>) {
        login_redirect_limited(ctx, path, headers, None).await
    }

    /// [`login_redirect_for`] under the handoff rate limit `limit`, if given.
    async fn login_redirect_limited(
        ctx: &UnauthenticatedRequestContext,
        path: &str,
        headers: &[(&str, &str)],
        limit: Option<std::sync::Arc<crate::handoff::RateLimit>>,
    ) -> (StatusCode, Option<String>) {
        let mut builder = poem::http::Request::builder().uri(path);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (parts, ()) = builder.body(()).unwrap().into_parts();
        let mut req = Request::from_parts(
            poem::RequestParts::from((
                parts,
                poem::web::LocalAddr::default(),
                poem::web::RemoteAddr::default(),
                poem::http::uri::Scheme::HTTP,
            )),
            poem::Body::empty(),
        );
        // Positive control: the address under test, query and all, is the
        // one the redirect reads.
        assert_eq!(req.original_uri().to_string(), path);
        req.extensions_mut().insert(ctx.clone());
        if let Some(limit) = limit {
            req.extensions_mut().insert(limit);
        }
        let response = crate::common::login_redirect(&req).await;
        let location = response
            .headers()
            .get(poem::http::header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        (response.status(), location)
    }

    /// A visitor without a session on a bound host starts a handoff: a 303
    /// to the handoff start on the control-plane host named in the
    /// configuration, with a challenge and the nonce cookie; the request's
    /// Host chooses neither origin. Other hosts keep their own login page.
    #[tokio::test]
    async fn bound_host_sends_sign_in_to_the_control_plane() {
        let (ctx, _db) = context(true).await;
        {
            let mut config = ctx.services().config.lock().await;
            config.store.external_host = Some("warpgate.example.test".into());
            config.store.http.external_port = Some(8443);
        }
        let start = "https://warpgate.example.test:8443/@warpgate/handoff/start?challenge=";
        let on_target = [("host", TARGET_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, location) = login_redirect_for(&ctx, "/app?a=1", &on_target).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = location.unwrap();
        assert!(location.starts_with(start), "{location}");
        assert!(location.len() > start.len(), "{location}");
        // The page to return to stays on the server, not in the address.
        assert!(!location.contains("app"), "{location}");

        // The bound host reached through a trusted X-Forwarded-Host is bound
        // all the same, and the redirect names the configured hosts only.
        let forwarded = [
            ("host", "other.example"),
            ("x-forwarded-host", TARGET_HOST),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (_, location) = login_redirect_for(&ctx, "/app", &forwarded).await;
        let location = location.unwrap();
        assert!(location.starts_with(start), "{location}");
        assert!(!location.contains("other"), "{location}");

        // A fetch gets the 401 without a redirect.
        let (status, location) = login_redirect_for(&ctx, "/app", &[("host", TARGET_HOST)]).await;
        assert_eq!((status, location), (StatusCode::UNAUTHORIZED, None));

        // Plain HTTP (the nonce cookie is a `__Host-` cookie): no handoff.
        let plain = [
            ("host", TARGET_HOST),
            ("x-forwarded-proto", "http"),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (status, location) = login_redirect_for(&ctx, "/app", &plain).await;
        assert_eq!((status, location), (StatusCode::UNAUTHORIZED, None));

        // Other hosts keep their own login page.
        let on_main = [("host", MAIN_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, location) = login_redirect_for(&ctx, "/app", &on_main).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(location.as_deref(), Some("/@warpgate#/login?next=%2Fapp"));
    }

    /// Addresses of Warpgate's own pages (such as a failed SSO return's) sent
    /// from a bound host carry the configured control-plane origin; from
    /// other hosts they stay site-relative.
    #[tokio::test]
    async fn gateway_pages_origin_is_the_control_plane_on_a_bound_host() {
        let (ctx, _db) = context(false).await;
        {
            let mut config = ctx.services().config.lock().await;
            config.store.external_host = Some("warpgate.example.test".into());
            config.store.http.external_port = Some(8443);
        }
        let origin = |host: &'static str| {
            let mut req =
                scoped_request(&Method::GET, "/@warpgate/api/sso/return", &[("host", host)]);
            req.extensions_mut().insert(ctx.clone());
            async move { crate::common::gateway_pages_origin(&req).await }
        };
        assert_eq!(
            origin(TARGET_HOST).await,
            "https://warpgate.example.test:8443"
        );
        assert_eq!(origin(MAIN_HOST).await, "");
    }

    /// With `http.external_host` naming the control plane apart from the
    /// global `external_host` (which may itself be a bound site), the
    /// handoff starts on `http.external_host`.
    #[tokio::test]
    async fn bound_host_sign_in_goes_to_http_external_host() {
        let (ctx, _db) = context(false).await;
        {
            let mut config = ctx.services().config.lock().await;
            config.store.external_host = Some("vm.example.test".into());
            config.store.http.external_host = Some("admin.example.test".into());
            config.store.http.external_port = Some(8443);
        }
        let on_target = [("host", TARGET_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, location) = login_redirect_for(&ctx, "/", &on_target).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = location.unwrap();
        assert!(
            location
                .starts_with("https://admin.example.test:8443/@warpgate/handoff/start?challenge="),
            "{location}"
        );
    }

    /// Past the source address's rate limit, a bound host opens no handoff
    /// and refuses with a plain 429.
    #[tokio::test]
    async fn bound_host_sign_in_past_the_rate_limit_is_refused() {
        let (ctx, db) = context(false).await;
        {
            let mut config = ctx.services().config.lock().await;
            config.store.external_host = Some("warpgate.example.test".into());
        }
        let limit = std::sync::Arc::new(crate::handoff::RateLimit::per_minute(
            std::num::NonZeroU32::new(1).unwrap(),
        ));
        let on_target = [("host", TARGET_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, _) = login_redirect_limited(&ctx, "/", &on_target, Some(limit.clone())).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let (status, location) = login_redirect_limited(&ctx, "/", &on_target, Some(limit)).await;
        assert_eq!((status, location), (StatusCode::TOO_MANY_REQUESTS, None));
        assert_eq!(
            warpgate_db_entities::HttpHandoff::count(&db).await.unwrap(),
            1
        );
    }

    /// Without a configured control-plane host, or when the binding cannot
    /// be looked up, a bound host sends the visitor to no login page.
    #[tokio::test]
    async fn bound_host_without_a_control_plane_redirects_nowhere() {
        let on_target = [("host", TARGET_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (ctx, db) = context(false).await;
        assert_eq!(
            login_redirect_for(&ctx, "/app", &on_target).await,
            (StatusCode::UNAUTHORIZED, None)
        );

        ctx.services().config.lock().await.store.external_host =
            Some("warpgate.example.test".into());
        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        assert_eq!(
            login_redirect_for(&ctx, "/app", &on_target).await,
            (StatusCode::UNAUTHORIZED, None)
        );
    }

    const UNBOUND_HOST: &str = "console.warpgate.example.test";
    const LOGIN_AT_CONTROL_PLANE: &str = "https://warpgate.example.test:8443/@warpgate#/login";

    async fn unbound_context(
        trust_x_forwarded: bool,
    ) -> (UnauthenticatedRequestContext, DatabaseConnection) {
        let (ctx, _db) = context(trust_x_forwarded).await;
        {
            let mut config = ctx.services().config.lock().await;
            config.store.external_host = Some(MAIN_HOST.into());
            config.store.http.external_port = Some(8443);
        }
        (ctx, _db)
    }

    /// A navigation on an unbound host under the base host goes to the
    /// control plane's login page, with no `next` to loop back with.
    #[tokio::test]
    async fn unbound_host_navigation_goes_to_the_control_plane_login() {
        let (ctx, _db) = unbound_context(false).await;
        let nav = [("host", UNBOUND_HOST), NAVIGATION[0], NAVIGATION[1]];
        for path in ["/", "/app?a=1"] {
            let (status, location) = login_redirect_for(&ctx, path, &nav).await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(location.as_deref(), Some(LOGIN_AT_CONTROL_PLANE));
        }
    }

    /// Fetches and non-GET requests on an unbound host stay a plain 401.
    #[tokio::test]
    async fn unbound_host_fetch_and_non_get_stay_401() {
        let (ctx, _db) = unbound_context(false).await;
        let fetch = [("host", UNBOUND_HOST)];
        assert_eq!(
            login_redirect_for(&ctx, "/app", &fetch).await,
            (StatusCode::UNAUTHORIZED, None)
        );
        let cors = [
            ("host", UNBOUND_HOST),
            NAVIGATION[0],
            ("sec-fetch-mode", "cors"),
        ];
        assert_eq!(
            login_redirect_for(&ctx, "/app", &cors).await,
            (StatusCode::UNAUTHORIZED, None)
        );
        let mut req = scoped_request(
            &Method::POST,
            "/app",
            &[("host", UNBOUND_HOST), NAVIGATION[0], NAVIGATION[1]],
        );
        req.extensions_mut().insert(ctx.clone());
        let response = crate::common::login_redirect(&req).await;
        // As before: no absolute control-plane address for a POST.
        assert_eq!(
            response
                .headers()
                .get(poem::http::header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/@warpgate#/login?next=%2Fapp"),
        );
    }

    /// The control-plane host and hosts outside the base host keep the
    /// relative login address; a bound target host starts a handoff on the
    /// control plane.
    #[tokio::test]
    async fn other_hosts_keep_their_login_redirect() {
        let (ctx, _db) = unbound_context(false).await;
        let on_main = [("host", MAIN_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, location) = login_redirect_for(&ctx, "/app", &on_main).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(location.as_deref(), Some("/@warpgate#/login?next=%2Fapp"));

        let outside = [("host", "elsewhere.test"), NAVIGATION[0], NAVIGATION[1]];
        let (_, location) = login_redirect_for(&ctx, "/app", &outside).await;
        assert_eq!(location.as_deref(), Some("/@warpgate#/login?next=%2Fapp"));

        let on_target = [("host", TARGET_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, location) = login_redirect_for(&ctx, "/app", &on_target).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = location.unwrap();
        assert!(
            location.starts_with(
                "https://warpgate.example.test:8443/@warpgate/handoff/start?challenge="
            ),
            "{location}"
        );
    }

    /// With no control-plane host configured there is no base host, so
    /// nothing is unbound and the answer is as before.
    #[tokio::test]
    async fn unbound_host_without_a_control_plane_is_unchanged() {
        let (ctx, _db) = context(false).await;
        let nav = [("host", UNBOUND_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (status, location) = login_redirect_for(&ctx, "/app", &nav).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(location.as_deref(), Some("/@warpgate#/login?next=%2Fapp"));
    }

    /// The Host the request claims never chooses the redirect's target: an
    /// untrusted X-Forwarded-Host is ignored, a trusted one only decides
    /// which host the request is on, and a Host that is not a plain
    /// `host[:port]` places it nowhere.
    #[tokio::test]
    async fn forged_hosts_cannot_steer_the_unbound_redirect() {
        let (ctx, _db) = unbound_context(false).await;
        let forged = [
            ("host", UNBOUND_HOST),
            ("x-forwarded-host", "evil.example"),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (_, location) = login_redirect_for(&ctx, "/app", &forged).await;
        assert_eq!(location.as_deref(), Some(LOGIN_AT_CONTROL_PLANE));

        let (ctx, _db) = unbound_context(true).await;
        let forwarded = [
            ("host", "evil.example"),
            ("x-forwarded-host", UNBOUND_HOST),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (_, location) = login_redirect_for(&ctx, "/app", &forwarded).await;
        assert_eq!(location.as_deref(), Some(LOGIN_AT_CONTROL_PLANE));

        for host in [
            "evil.example@console.warpgate.example.test",
            "console.warpgate.example.test:80/x",
            "console.warpgate.example.test.evil.example",
        ] {
            let nav = [("host", host), NAVIGATION[0], NAVIGATION[1]];
            let (_, location) = login_redirect_for(&ctx, "/app", &nav).await;
            let location = location.unwrap_or_default();
            assert!(!location.contains("evil"), "{host}: {location}");
            assert_ne!(location, LOGIN_AT_CONTROL_PLANE, "{host}");
        }
    }

    const RELATIVE_LOGIN: &str = "/@warpgate#/login?next=%2Fapp";

    /// The login redirect for an already-built request, as
    /// [`login_redirect_for`] answers for one it builds.
    async fn login_redirect_on(
        ctx: &UnauthenticatedRequestContext,
        mut req: Request,
    ) -> (StatusCode, Option<String>) {
        req.extensions_mut().insert(ctx.clone());
        let response = crate::common::login_redirect(&req).await;
        let location = response
            .headers()
            .get(poem::http::header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        (response.status(), location)
    }

    /// Nothing in the path or query reaches the redirect's address.
    #[tokio::test]
    async fn unbound_redirect_ignores_the_path_and_query() {
        let (ctx, _db) = unbound_context(false).await;
        let nav = [("host", UNBOUND_HOST), NAVIGATION[0], NAVIGATION[1]];
        for path in [
            "//evil.example/x",
            "/%5Cevil.example",
            "/\\evil.example",
            "/?next=https://evil.example",
            "/app?next=//evil.example&redirect=https://evil.example",
        ] {
            let (status, location) = login_redirect_for(&ctx, path, &nav).await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "{path}");
            assert_eq!(location.as_deref(), Some(LOGIN_AT_CONTROL_PLANE), "{path}");
        }
        // A fragment is never sent in a request target, so none is tested.
    }

    /// Which host the request is on is decided by the Host header, and by
    /// X-Forwarded-Host only when it is trusted.
    #[tokio::test]
    async fn forwarded_host_decides_the_unbound_redirect_only_when_trusted() {
        // Untrusted: Host is the control plane, so the forwarded unbound
        // host is ignored and the redirect stays relative.
        let (ctx, _db) = unbound_context(false).await;
        let headers = [
            ("host", MAIN_HOST),
            ("x-forwarded-host", UNBOUND_HOST),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (status, location) = login_redirect_for(&ctx, "/app", &headers).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(location.as_deref(), Some(RELATIVE_LOGIN));

        // Trusted: the forwarded host is the control plane, so the request
        // is on it whatever Host says, and the redirect stays relative.
        let (ctx, _db) = unbound_context(true).await;
        let headers = [
            ("host", UNBOUND_HOST),
            ("x-forwarded-host", MAIN_HOST),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (status, location) = login_redirect_for(&ctx, "/app", &headers).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(location.as_deref(), Some(RELATIVE_LOGIN));
    }

    /// The address is built by `construct_control_plane_url`: with
    /// `http.external_host` set (host and port), it names that, not
    /// `external_host`; and that host is itself served, so it keeps the
    /// relative redirect.
    #[tokio::test]
    async fn unbound_redirect_names_the_http_external_host() {
        let (ctx, _db) = unbound_context(false).await;
        ctx.services().config.lock().await.store.http.external_host =
            Some("ctl.warpgate.example.test:9443".into());
        let nav = [("host", UNBOUND_HOST), NAVIGATION[0], NAVIGATION[1]];
        let (_, location) = login_redirect_for(&ctx, "/app", &nav).await;
        assert_eq!(
            location.as_deref(),
            Some("https://ctl.warpgate.example.test:9443/@warpgate#/login"),
        );

        let on_control_plane = [
            ("host", "ctl.warpgate.example.test:9443"),
            NAVIGATION[0],
            NAVIGATION[1],
        ];
        let (_, location) = login_redirect_for(&ctx, "/app", &on_control_plane).await;
        assert_eq!(location.as_deref(), Some(RELATIVE_LOGIN));
    }

    /// Only a navigation is redirected: a websocket upgrade and a no-cors
    /// fetch, though they accept HTML, get the 401.
    #[tokio::test]
    async fn unbound_host_other_fetch_modes_get_401() {
        let (ctx, _db) = unbound_context(false).await;
        for mode in ["websocket", "no-cors", "same-origin"] {
            let headers = [
                ("host", UNBOUND_HOST),
                NAVIGATION[0],
                ("sec-fetch-mode", mode),
            ];
            assert_eq!(
                login_redirect_for(&ctx, "/app", &headers).await,
                (StatusCode::UNAUTHORIZED, None),
                "{mode}"
            );
        }
    }

    /// A cluster peer's forwarded request, an IP-literal Host and a failed
    /// target lookup are not on an unbound host: each keeps the answer it had.
    #[tokio::test]
    async fn requests_outside_an_unbound_host_keep_the_old_answer() {
        let (ctx, db) = unbound_context(false).await;
        let nav = |host: &'static str| [("host", host), NAVIGATION[0], NAVIGATION[1]];
        let request = |host: &'static str| scoped_request(&Method::GET, "/app", &nav(host));

        let mut peer = request(UNBOUND_HOST);
        peer.extensions_mut().insert(ClusterPeer {
            node_id: NodeId(Uuid::new_v4()),
        });
        assert!(!is_unbound_host(&ctx, &peer).await);
        assert_eq!(
            login_redirect_on(&ctx, peer).await,
            (StatusCode::TEMPORARY_REDIRECT, Some(RELATIVE_LOGIN.into()))
        );

        let mut plain = request(UNBOUND_HOST);
        plain.extensions_mut().insert(PlainHttpListener(true));
        assert!(!is_unbound_host(&ctx, &plain).await);
        assert_eq!(
            login_redirect_on(&ctx, plain).await,
            (StatusCode::TEMPORARY_REDIRECT, Some(RELATIVE_LOGIN.into()))
        );

        for host in ["192.0.2.1:8443", "[2001:db8::1]:8443", "127.0.0.1"] {
            assert!(!is_unbound_host(&ctx, &request(host)).await, "{host}");
            assert_eq!(
                login_redirect_on(&ctx, request(host)).await,
                (StatusCode::TEMPORARY_REDIRECT, Some(RELATIVE_LOGIN.into())),
                "{host}"
            );
        }

        // Positive control: the same request on the unbound host is
        // redirected to the control plane.
        assert!(is_unbound_host(&ctx, &request(UNBOUND_HOST)).await);

        // With the target lookup failing, nothing is known about the host:
        // not unbound, and the login redirect is the plain 401.
        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        assert!(!is_unbound_host(&ctx, &request(UNBOUND_HOST)).await);
        assert_eq!(
            login_redirect_on(&ctx, request(UNBOUND_HOST)).await,
            (StatusCode::UNAUTHORIZED, None)
        );
    }

    /// Whether `inject_request_authorization` lets `session` count for this
    /// request.
    async fn counts(
        ctx: &UnauthenticatedRequestContext,
        session: &poem::session::Session,
        method: &Method,
        path: &str,
        host: &str,
    ) -> bool {
        use warpgate_common_http::auth::AuthenticatedRequestContext;
        let app = make_sync(|req: Request| {
            if req.data::<AuthenticatedRequestContext>().is_some() {
                "auth"
            } else {
                "anon"
            }
        })
        .around(crate::common::inject_request_authorization);
        let mut req = scoped_request(method, path, &[("host", host)]);
        req.extensions_mut().insert(ctx.clone());
        req.extensions_mut().insert(session.clone());
        let body = app.call(req).await.unwrap().into_body();
        body.into_string().await.unwrap() == "auth"
    }

    /// A target-host session counts only on its own target's host, for the
    /// proxied paths and the host-local sign-out; a control-plane sign-in
    /// counts on no bound host. A failed host lookup counts neither.
    #[tokio::test]
    async fn bound_and_control_plane_sessions_count_only_where_they_belong() {
        use warpgate_common_http::SessionAuthorization;

        use crate::common::{BoundSessionAuthorization, SessionExt};

        let (ctx, db) = context(false).await;
        let target = get_target_by_request_host(ctx.services(), TARGET_HOST)
            .await
            .unwrap()
            .unwrap();
        let bound = |target_id: warpgate_common::TargetId, hostname: &str| {
            let session = poem::session::Session::default();
            session.set_bound_auth(BoundSessionAuthorization {
                user_id: warpgate_common::UserId(Uuid::new_v4()),
                username: "alice".into(),
                target_id,
                hostname: hostname.into(),
            });
            session
        };
        let own = bound(target.id, TARGET_HOST);
        let get = Method::GET;
        let post = Method::POST;
        for (session, method, path, host, expected) in [
            (&own, &get, "/app", TARGET_HOST, true),
            (&own, &post, "/app/form", TARGET_HOST, true),
            (&own, &post, "/@warpgate/api/auth/logout", TARGET_HOST, true),
            (
                &own,
                &post,
                "/@warpgate/api/auth/sign-out",
                MAIN_HOST,
                false,
            ),
            (
                &own,
                &get,
                "/@warpgate/api/auth/sign-out",
                TARGET_HOST,
                false,
            ),
            // Signing out takes a POST; any page can cause a GET.
            (&own, &get, "/@warpgate/api/auth/logout", TARGET_HOST, false),
            (&own, &get, "/@warpgate/api/info", TARGET_HOST, false),
            (&own, &get, "/@warpgate/api/targets", TARGET_HOST, false),
            (&own, &get, "/app", MAIN_HOST, false),
            (&own, &get, "/app", OTHER_HOST, false),
            (&own, &post, "/@warpgate/api/auth/logout", MAIN_HOST, false),
        ] {
            assert_eq!(
                counts(&ctx, session, method, path, host).await,
                expected,
                "{method} {path} on {host}"
            );
        }
        // The same hostname written fully qualified, or in capitals, is the
        // same host.
        let qualified = format!("{}.", TARGET_HOST.split(':').next().unwrap());
        for hostname in [qualified.clone(), qualified.to_uppercase()] {
            let session = bound(target.id, &hostname);
            assert!(
                counts(&ctx, &session, &get, "/app", TARGET_HOST).await,
                "{hostname}"
            );
        }
        // Another target's session, or one for another hostname, counts
        // nowhere here.
        for session in [
            bound(warpgate_common::TargetId(Uuid::new_v4()), TARGET_HOST),
            bound(target.id, "other.example.test"),
        ] {
            assert!(!counts(&ctx, &session, &get, "/app", TARGET_HOST).await);
        }

        let signed_in = poem::session::Session::default();
        signed_in.set_auth(SessionAuthorization::User {
            user_id: warpgate_common::UserId(Uuid::new_v4()),
            username: "alice".into(),
        });
        assert!(counts(&ctx, &signed_in, &get, "/app", MAIN_HOST).await);
        assert!(!counts(&ctx, &signed_in, &get, "/app", TARGET_HOST).await);
        assert!(
            !counts(
                &ctx,
                &signed_in,
                &post,
                "/@warpgate/api/auth/logout",
                TARGET_HOST
            )
            .await
        );

        // Fail closed when the host cannot be resolved.
        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        assert!(!counts(&ctx, &own, &get, "/app", TARGET_HOST).await);
        assert!(!counts(&ctx, &signed_in, &get, "/app", MAIN_HOST).await);
    }

    /// The sign-out of the whole sign-in is served on the host of a target
    /// that has the option, as POST only, and on no other bound host.
    #[tokio::test]
    async fn the_whole_sign_out_is_served_on_a_bound_host_with_the_option() {
        const TRUSTED_HOST: &str = "trusted.example.test:8443";
        const BROKEN_HOST: &str = "broken.example.test:8443";
        let (ctx, db) = context(false).await;
        bind_target_with(&db, TRUSTED_HOST, Some("/signed-out")).await;
        // A stored value that would be refused on save counts as unset.
        bind_target_with(&db, BROKEN_HOST, Some("//elsewhere.example")).await;
        for prefix in ["/@warpgate", "/_warpgate"] {
            let path = format!("{prefix}{SIGN_OUT_PATH}");
            for (method, host, expected) in [
                (Method::POST, TRUSTED_HOST, false),
                (Method::GET, TRUSTED_HOST, true),
                (Method::POST, TARGET_HOST, true),
                (Method::POST, BROKEN_HOST, true),
                (Method::POST, MAIN_HOST, false),
            ] {
                assert_eq!(
                    refused(&ctx, &method, &path, &[("host", host)]).await,
                    expected,
                    "{method} {path} on {host}"
                );
            }
        }
    }

    #[tokio::test]
    async fn underscore_prefix_is_scoped_too() {
        let (ctx, _db) = context(false).await;
        for (method, path, expected) in [
            (Method::GET, "/_warpgate/admin/api/users", true),
            (Method::GET, "/_warpgate/api/targets", true),
            (Method::GET, "/_warpgate/api/info", true),
            (Method::POST, "/_warpgate/api/auth/login", true),
            (Method::POST, "/_warpgate/api/auth/logout", false),
            (Method::GET, "/_warpgate/assets/index.js", false),
            (Method::GET, "/_warpgate/api/sso/return", true),
        ] {
            assert_eq!(
                refused(&ctx, &method, path, &[("host", TARGET_HOST)]).await,
                expected,
                "{method} {path}"
            );
        }
    }

    /// On a bound host the SSO return does not exist: GET and POST answer
    /// exactly as an unknown route under the user API does (status, headers
    /// and body), with the real user API mounted under both prefixes. The
    /// control-plane host still routes it.
    #[tokio::test]
    async fn sso_return_on_a_bound_host_answers_as_an_unknown_route() {
        let (ctx, _db) = context(false).await;
        let mount = || {
            Route::new()
                .nest(
                    "/api",
                    poem_openapi::OpenApiService::new(crate::api::get(), "test", "0")
                        .server("/@warpgate/api"),
                )
                .with(ManagementScopeMiddleware)
        };
        let app = Route::new()
            .nest("/@warpgate", mount())
            .nest("/_warpgate", mount())
            .data(ctx)
            .with(poem::session::ServerSession::new(
                poem::session::CookieConfig::default(),
                poem::session::MemoryStorage::new(),
            ));
        let response = |method: Method, path: String, host: &'static str| {
            let req = scoped_request(&method, &path, &[("host", host)]);
            let app = &app;
            async move {
                let response = app.get_response(req).await;
                let status = response.status();
                let mut headers: Vec<(String, String)> = response
                    .headers()
                    .iter()
                    .map(|(name, value)| {
                        (name.to_string(), value.to_str().unwrap_or("").to_owned())
                    })
                    .collect();
                headers.sort();
                let body = response.into_body().into_vec().await.unwrap();
                (status, headers, body)
            }
        };

        for prefix in ["/@warpgate", "/_warpgate"] {
            let unknown = format!("{prefix}/api/no-such-route");
            let sso_return = format!("{prefix}/api/sso/return");
            for method in [Method::GET, Method::POST] {
                let expected = response(method.clone(), unknown.clone(), TARGET_HOST).await;
                assert_eq!(expected.0, StatusCode::NOT_FOUND, "{method} {unknown}");
                for path in [sso_return.clone(), format!("{sso_return}?code=c&state=s")] {
                    assert_eq!(
                        response(method.clone(), path.clone(), TARGET_HOST).await,
                        expected,
                        "{method} {path}"
                    );
                }

                // The control-plane host routes the SSO return (it fails
                // here without a handshake, but not as a missing route) and
                // answers 404 for the unknown one.
                let (status, ..) = response(method.clone(), sso_return.clone(), MAIN_HOST).await;
                assert!(
                    status != StatusCode::NOT_FOUND && status != StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {sso_return} on {MAIN_HOST}: {status}"
                );
                let (status, ..) = response(method.clone(), unknown.clone(), MAIN_HOST).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{method} {unknown}");
            }
        }
    }

    /// The middleware over both mounts: out-of-scope routes, the sign-in
    /// routes and the SSO return among them, are 404 on the bound host
    /// whatever the credentials, assets are served, other hosts are
    /// untouched, and a failed lookup is 503.
    #[tokio::test]
    async fn middleware_hides_the_management_surface_on_a_bound_host() {
        let (ctx, db) = context(false).await;
        let mount = || make_sync(|_| "served").with(ManagementScopeMiddleware);
        let app = Route::new()
            .nest("/@warpgate", mount())
            .nest("/_warpgate", mount())
            .data(ctx);
        let status = |method: Method, path: &'static str, host: &'static str| {
            let req = scoped_request(&method, path, &[("host", host), ("x-warpgate-token", "t")]);
            let app = &app;
            async move { app.get_response(req).await.status() }
        };

        for (method, path) in ADMIN_API.into_iter().chain(USER_API).chain(SIGN_IN) {
            assert_eq!(
                status(method.clone(), path, TARGET_HOST).await,
                StatusCode::NOT_FOUND,
                "{method} {path}"
            );
            assert_eq!(
                status(method.clone(), path, MAIN_HOST).await,
                StatusCode::OK,
                "{method} {path}"
            );
        }
        for (method, path) in BOUND_HOST_SERVED {
            for host in [TARGET_HOST, MAIN_HOST] {
                assert_eq!(
                    status(method.clone(), path, host).await,
                    StatusCode::OK,
                    "{method} {path} on {host}"
                );
            }
        }
        // The login page's custom logo goes with it.
        assert_eq!(
            status(Method::GET, "/@warpgate/api/logo", TARGET_HOST).await,
            StatusCode::NOT_FOUND
        );

        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        for path in ["/@warpgate/admin/api/users", "/@warpgate/api/info"] {
            assert_eq!(
                status(Method::GET, path, TARGET_HOST).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{path}"
            );
        }
        assert_eq!(
            status(Method::GET, "/@warpgate/assets/index.js", TARGET_HOST).await,
            StatusCode::OK
        );
    }

    /// [`context`] with the control-plane host set to [`MAIN_HOST`].
    async fn context_with_external_host() -> (UnauthenticatedRequestContext, DatabaseConnection) {
        let (ctx, db) = context(false).await;
        ctx.services().config.lock().await.store.external_host = Some(MAIN_HOST.to_owned());
        (ctx, db)
    }

    /// The scope over both mounts, with the external host configured: the
    /// status of each request.
    async fn scoped_status(
        ctx: UnauthenticatedRequestContext,
        method: &Method,
        path: &str,
        headers: &[(&str, &str)],
    ) -> StatusCode {
        let mount = || make_sync(|_| "served").with(ManagementScopeMiddleware);
        let app = Route::new()
            .nest("/@warpgate", mount())
            .nest("/_warpgate", mount())
            .data(ctx);
        app.get_response(scoped_request(method, path, headers))
            .await
            .status()
    }

    const UNDER_BASE_BOUND_HOST: &str = "app.warpgate.example.test:8443";

    const UNBOUND_HOST_REFUSED: [(Method, &str); 6] = [
        (Method::GET, "/@warpgate"),
        (Method::GET, "/@warpgate/api/info"),
        (Method::GET, "/@warpgate/api/sso/providers"),
        (Method::GET, "/@warpgate/api/sso/auto-start"),
        (Method::GET, "/_warpgate/api/info"),
        (Method::GET, "/_warpgate"),
    ];

    fn every_route() -> impl Iterator<Item = (Method, &'static str)> {
        UNBOUND_HOST_REFUSED
            .into_iter()
            .chain(ADMIN_API)
            .chain(USER_API)
            .chain(BOUND_HOST_SERVED)
            .chain(SIGN_IN)
    }

    /// An unbound host under the base host, in any case and with any port, gets
    /// 404 on both mounts, the UI and assets included.
    #[tokio::test]
    async fn unbound_host_under_the_base_gets_404_on_the_whole_surface() {
        let (ctx, _db) = context_with_external_host().await;
        for host in [
            "foo.warpgate.example.test",
            "foo.warpgate.example.test:8888",
            "FOO.Warpgate.Example.TEST",
            "Foo.warpgate.example.test:443",
            "a.b.warpgate.example.test",
            "foo.warpgate.example.test.",
            "foo.warpgate.example.test:notaport",
            "x@foo.warpgate.example.test",
            "x@warpgate.example.test",
            "warpgate.example.test:notaport",
        ] {
            for (method, path) in every_route() {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::NOT_FOUND,
                    "{method} {path} on {host}"
                );
            }
        }
    }

    /// The probe case, and any host outside the base: unchanged, served.
    #[tokio::test]
    async fn hosts_outside_the_base_behave_as_before() {
        let (ctx, _db) = context_with_external_host().await;
        for host in [
            "127.0.0.1",
            "127.0.0.1:8888",
            "[::1]:8888",
            "10.1.2.3",
            "localhost:8888",
            "wg",
            "wg:8888",
            "other.example.test",
            "evilwarpgate.example.test",
            "warpgate.example.test.evil.test",
            "example.test",
        ] {
            for (method, path) in UNBOUND_HOST_REFUSED {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::OK,
                    "{method} {path} on {host}"
                );
            }
        }
        // The target binding outside the base is narrowed as before.
        for (method, path) in ADMIN_API {
            assert_eq!(
                scoped_status(ctx.clone(), &method, path, &[("host", TARGET_HOST)]).await,
                StatusCode::NOT_FOUND,
                "{method} {path}"
            );
        }
    }

    /// With no external host there is no base host: nothing is gated.
    #[tokio::test]
    async fn no_external_host_gates_nothing() {
        let (ctx, _db) = context(false).await;
        for (method, path) in UNBOUND_HOST_REFUSED {
            assert_eq!(
                scoped_status(
                    ctx.clone(),
                    &method,
                    path,
                    &[("host", "foo.warpgate.example.test")]
                )
                .await,
                StatusCode::OK,
                "{method} {path}"
            );
        }
    }

    /// The external host keeps every route; its case, a trailing dot and
    /// any port do not matter.
    #[tokio::test]
    async fn external_host_serves_everything() {
        let (ctx, _db) = context_with_external_host().await;
        for host in [
            MAIN_HOST,
            "WARPGATE.example.test",
            "warpgate.example.test:8888",
            "Warpgate.Example.Test:443",
            "warpgate.example.test.",
        ] {
            for (method, path) in every_route() {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::OK,
                    "{method} {path} on {host}"
                );
            }
        }
    }

    /// A host bound to a target keeps the narrowed set, under the base host or
    /// not, and in any letter case of its name.
    #[tokio::test]
    async fn bound_host_keeps_its_narrowed_behaviour() {
        let (ctx, db) = context_with_external_host().await;
        bind_target(&db, UNDER_BASE_BOUND_HOST).await;
        for host in [
            TARGET_HOST,
            UNDER_BASE_BOUND_HOST,
            "APP.warpgate.example.test:8443",
        ] {
            for (method, path) in BOUND_HOST_SERVED {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::OK,
                    "{method} {path} on {host}"
                );
            }
            for (method, path) in ADMIN_API.into_iter().chain(USER_API).chain(SIGN_IN) {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::NOT_FOUND,
                    "{method} {path} on {host}"
                );
            }
        }
    }

    /// The forwarded host decides, as for bindings, only when trusted.
    #[tokio::test]
    async fn forwarded_host_is_used_only_when_trusted() {
        let headers = [
            ("host", "foo.warpgate.example.test"),
            ("x-forwarded-host", MAIN_HOST),
        ];
        let (ctx, _db) = context_with_external_host().await;
        assert_eq!(
            scoped_status(ctx, &Method::GET, "/@warpgate/api/info", &headers).await,
            StatusCode::NOT_FOUND
        );
        let (ctx, _db) = context_with_external_host().await;
        ctx.services()
            .config
            .lock()
            .await
            .store
            .http
            .trust_x_forwarded_headers = true;
        let ctx = UnauthenticatedRequestContext::new(ctx.services().clone()).await;
        assert_eq!(
            scoped_status(ctx, &Method::GET, "/@warpgate/api/info", &headers).await,
            StatusCode::OK
        );
    }

    /// Not gated: a cluster peer's forwarded request, a plain-HTTP loopback
    /// listener (it has its own host check), the liveness route, and any
    /// path that is not Warpgate's own.
    #[tokio::test]
    async fn host_gate_exemptions() {
        let (ctx, _db) = context_with_external_host().await;
        let host = [("host", "foo.warpgate.example.test")];
        let run = |path: &'static str, peer: bool, plain: bool| {
            let ctx = ctx.clone();
            async move {
                let mut req = scoped_request(&Method::GET, path, &host);
                if peer {
                    req.extensions_mut().insert(ClusterPeer {
                        node_id: NodeId(Uuid::new_v4()),
                    });
                }
                if plain {
                    req.extensions_mut().insert(PlainHttpListener(true));
                }
                host_is_served(&ctx, &req).await.unwrap()
            }
        };
        assert!(!run("/@warpgate/api/info", false, false).await);
        assert!(run("/@warpgate/api/info", true, false).await);
        assert!(run("/@warpgate/api/info", false, true).await);
        assert!(run("/@warpgate/api/health", false, false).await);
        assert!(run("/_warpgate/api/health", false, false).await);
        assert!(run("/app", false, false).await);
    }

    /// With a base host and no usable host header, the gate refuses.
    #[tokio::test]
    async fn missing_host_under_a_base_is_not_served() {
        let (ctx, _db) = context_with_external_host().await;
        let req = scoped_request(&Method::GET, "/@warpgate/api/info", &[]);
        assert!(!host_is_served(&ctx, &req).await.unwrap());
        // No base host: nothing is gated, as before.
        let (ctx, _db) = context(false).await;
        assert!(host_is_served(&ctx, &req).await.unwrap());
    }

    /// The control-plane host (`http.external_host`) is served like the
    /// external host; a sibling of it is not.
    #[tokio::test]
    async fn control_plane_host_is_served_and_its_sibling_is_not() {
        let (ctx, _db) = context_with_external_host().await;
        ctx.services().config.lock().await.store.http.external_host =
            Some("admin.warpgate.example.test".to_owned());
        for host in [
            "admin.warpgate.example.test",
            "ADMIN.warpgate.example.test:8888",
            "admin.warpgate.example.test.",
        ] {
            for (method, path) in every_route() {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::OK,
                    "{method} {path} on {host}"
                );
            }
        }
        for host in [
            "foo.warpgate.example.test",
            "admin.foo.warpgate.example.test",
        ] {
            for (method, path) in every_route() {
                assert_eq!(
                    scoped_status(ctx.clone(), &method, path, &[("host", host)]).await,
                    StatusCode::NOT_FOUND,
                    "{method} {path} on {host}"
                );
            }
        }
    }

    /// A target lookup error on an unbound-looking host under the base is 503.
    #[tokio::test]
    async fn target_lookup_error_under_the_base_is_503() {
        let (ctx, db) = context_with_external_host().await;
        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        for (method, path) in UNBOUND_HOST_REFUSED {
            assert_eq!(
                scoped_status(
                    ctx.clone(),
                    &method,
                    path,
                    &[("host", "foo.warpgate.example.test")]
                )
                .await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn ip_literals_are_recognised() {
        for (host, expected) in [
            ("127.0.0.1", true),
            ("127.0.0.1:8888", true),
            ("[::1]", true),
            ("[::1]:8888", true),
            ("wg", false),
            ("foo.warpgate.example.test", false),
            ("1.2.3.4.example.test", false),
        ] {
            assert_eq!(is_ip_literal(host), expected, "{host}");
        }
    }

    #[test]
    fn request_hostname_accepts_only_plain_host_and_port() {
        for (host, expected) in [
            ("wg", Some("wg")),
            ("Foo.Example.test:8888", Some("Foo.Example.test")),
            ("foo.example.test.", Some("foo.example.test.")),
            ("[::1]:8888", Some("[::1]")),
            ("127.0.0.1", Some("127.0.0.1")),
            ("foo.example.test:", Some("foo.example.test")),
            ("foo.example.test:notaport", None),
            ("x@foo.example.test", None),
            ("foo.example.test/path", None),
            ("foo.example.test..", None),
            ("a..b", None),
            ("a..b:8888", None),
            (".a.b", None),
            (".", None),
            ("", None),
        ] {
            assert_eq!(request_hostname(host), expected, "{host:?}");
        }
    }

    #[test]
    fn host_names_matches_the_hostname_only() {
        for (host, expected) in [
            ("warpgate.example.test", true),
            ("WarpGate.Example.test:8888", true),
            ("warpgate.example.test.", true),
            ("warpgate.example.test.:8888", true),
            ("sub.warpgate.example.test", false),
            ("warpgate.example.test.evil.test", false),
            ("x@warpgate.example.test", false),
            ("", false),
            ("warpgate.example.test:notaport", false),
        ] {
            assert_eq!(host_names(host, MAIN_HOST), expected, "{host}");
        }
    }
}
