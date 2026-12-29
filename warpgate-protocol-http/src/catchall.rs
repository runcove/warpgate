use std::sync::Arc;

use poem::http::StatusCode;
use poem::session::Session;
use poem::web::websocket::WebSocket;
use poem::web::{Data, FromRequest, Redirect};
use poem::{Body, IntoResponse, Request, Response, handler};
use serde::Deserialize;
use tokio::sync::{Mutex, broadcast};
use tracing::{Instrument, debug, info_span, warn};
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    AllowlistRefusal, Target, TargetHTTPOptions, TargetId, WarpgateError, host_binding_conflict,
    same_binding_hostname,
};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::get_client_ip;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
};
use warpgate_core::live_streams::{LiveStreamKind, host_binding};
use warpgate_core::target_refusals::RequestOrigin;
use warpgate_core::{
    AdmittedTarget, ConfigProvider, Services, TargetAuthorization, TargetSessionStart,
    ticket_session_still_grants,
};
use warpgate_db_entities::Ticket::{self, TicketOrigin};

use crate::app_names::{configured_app_name, request_app_name};
use crate::approval_gate::resolve_admin_approval;
use crate::client_cache::HttpClientCache;
use crate::common::{SessionExt, login_redirect};
use crate::not_answering_page::not_answering_page;
use crate::proxy::{proxy_normal_request, proxy_websocket_request};
use crate::session::SessionStore;
use crate::viewer::{
    ViewerLease, ViewerRefusal, claim_viewer, viewer_busy_response, viewer_several_nodes_response,
};

#[derive(Deserialize)]
struct QueryParams {
    #[serde(rename = "warpgate-target")]
    warpgate_target: Option<String>,
}

pub fn target_select_redirect() -> Response {
    Redirect::temporary("/@warpgate").into_response()
}

#[handler]
#[allow(clippy::too_many_arguments)]
pub async fn catchall_endpoint(
    req: &Request,
    ws: Option<WebSocket>,
    session: &Session,
    body: Body,
    ctx: Data<&AuthenticatedRequestContext>,
    unauthenticated_ctx: Data<&UnauthenticatedRequestContext>,
    http_client_cache: Data<&HttpClientCache>,
    session_store: Data<&Arc<Mutex<SessionStore>>>,
) -> poem::Result<Response> {
    let Some(RequestTarget {
        authorization,
        remember,
    }) = get_target_for_request(req, &ctx).await?
    else {
        // A session for this host's target, whose user may no longer use it:
        // answered as a visitor without a session is, who ends on the page
        // that says so. The control plane refuses the handoff, so this does
        // not go round.
        if session.get_bound_auth().is_some()
            && request_app_name(&unauthenticated_ctx, req).await.is_some()
        {
            return Ok(login_redirect(req).await);
        }
        return Ok(target_select_redirect());
    };

    if remember {
        session.set_target_name(authorization.target().name.clone());
    }

    let RequestAuthorization::Session(_) = &ctx.auth else {
        return Err(poem::Error::from_status(
            poem::http::StatusCode::UNAUTHORIZED,
        ));
    };

    let (handle, close_rx, keepalive_guard) = {
        let mut store = session_store.lock().await;
        let handle = store.handle_for_request(req, &unauthenticated_ctx).await?;
        let id = handle.lock().await.user_session_id();
        let close_rx = store.close_receiver_by_id(id).ok_or_else(|| {
            poem::Error::from_status(poem::http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;
        let ends_at = store.session_end(session);
        // From the store, not the request: a ticket's request carries no
        // keepalive of its own.
        let keepalive_guard = store.keepalive_guard(id, ends_at);
        (handle, close_rx, keepalive_guard)
    };

    // start_target_session already sets/checks session user info
    let started = handle
        .lock()
        .await
        .start_target_session(authorization)
        .await;
    let admitted = match started {
        // The session was revoked in the meantime, or the user is no longer
        // admitted under the name it holds, which no retry can change.
        Err(WarpgateError::UserSessionEnded | WarpgateError::UserNoLongerAdmitted) => {
            session.purge();
            return Err(poem::Error::from_status(
                poem::http::StatusCode::UNAUTHORIZED,
            ));
        }
        Ok(TargetSessionStart::Started(started)) => started,
        Err(error) => return Err(error.into()),
        Ok(TargetSessionStart::NeedsApproval(authorization)) => {
            // Fail early, before we get to websocket
            match resolve_admin_approval(req, &ctx, &handle, authorization).await? {
                Ok(started) => started,
                Err(response) => return Ok(response),
            }
        }
    };
    let close_rx = watch_admitted_request(
        ctx.services(),
        &ctx.auth,
        close_rx,
        admitted.target().id,
        host_binding(&admitted.target().options),
    )
    .await?;

    // `session` field is UserSession, not this
    let span = info_span!("", target_session=%admitted.id(), target=%admitted.target().name);

    let options = admitted.specific_target().options();
    if let Some(response) = allowlist_refusal(options, req, ws.is_some()) {
        return Ok(response);
    }
    // The slot is claimed only now: the request is fully admitted and watched
    // for revocation. A same-user claim waits for the old socket to let go, so
    // nothing connects upstream while two sockets could be live.
    let viewer = if ws.is_some() && options.single_websocket {
        match claim_viewer_slot(req, &ctx, &admitted)
            .instrument(span.clone())
            .await?
        {
            Ok(lease) => Some(lease),
            Err(response) => return Ok(response),
        }
    } else {
        None
    };

    Ok(match ws {
        Some(ws) => {
            proxy_websocket_request(req, ws, &ctx, admitted, close_rx, keepalive_guard, viewer)
                .instrument(span)
                .await?
                .into_response()
        }
        None => {
            async {
                let result = proxy_normal_request(
                    req,
                    *ctx,
                    body,
                    *http_client_cache,
                    admitted,
                    close_rx,
                    Some(keepalive_guard),
                )
                .await;
                match result {
                    Ok(response) => Ok(response),
                    Err(error) => {
                        let client_ip = get_client_ip(req, ctx.services()).await;
                        not_answering_page(req, client_ip.as_deref(), &error).ok_or(error)
                    }
                }
            }
            .instrument(span)
            .await?
        }
    })
}

/// The answer to a request outside the target's `path_allowlist` or
/// `websocket_paths`: 403 for the path, 405 for the method.
fn allowlist_refusal(
    options: &TargetHTTPOptions,
    req: &Request,
    is_upgrade: bool,
) -> Option<Response> {
    let refusal = options
        .check_request(req.method().as_str(), req.uri().path(), is_upgrade)
        .err()?;
    let (status, body) = match refusal {
        AllowlistRefusal::Path => (
            StatusCode::FORBIDDEN,
            "This path is not served for this target.",
        ),
        AllowlistRefusal::Method => (
            StatusCode::METHOD_NOT_ALLOWED,
            "This method is not served for this target.",
        ),
    };
    Some(
        Response::builder()
            .status(status)
            .content_type("text/plain; charset=utf-8")
            .body(body),
    )
}

/// Claims the one viewer slot of a `single_websocket` target, or gives the
/// response that refuses the viewer.
async fn claim_viewer_slot(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    admitted: &AdmittedTarget<TargetHTTPOptions>,
) -> poem::Result<Result<ViewerLease, Response>> {
    let target = admitted.target();
    match claim_viewer(req, ctx, admitted.id(), target.id, &target.name).await {
        Ok(lease) => Ok(Ok(lease)),
        Err(ViewerRefusal::Busy) => {
            debug!(target = %target.name, "Viewer refused: desktop is held");
            Ok(Err(viewer_busy_response()))
        }
        Err(ViewerRefusal::SeveralNodes) => {
            warn!(target = %target.name, "Viewer refused: this is not the only live Warpgate node");
            Ok(Err(viewer_several_nodes_response()))
        }
        Err(ViewerRefusal::NoUser) => Err(poem::Error::from_status(StatusCode::FORBIDDEN)),
    }
}

/// Registers a request under the rule that admitted it ([`LiveStreamKind`]), so
/// that the rule no longer holding ends it, then checks that rule again. A
/// revocation either finds the registration when it re-checks live requests, or
/// was written before this check and refuses the request here: none slips
/// between the first check and the registration. A check that errors refuses the
/// request.
///
/// A signed-in user's request follows their role, and so does that of a ticket
/// auto-approved on role access. A ticket authorization with no ticket is what
/// the public bypass gives ([`crate::public_target::admit`]), to an anonymous
/// visitor and to one signed in for the target alike: it holds only while the
/// target is public. Any other ticket's request ends with its session, which
/// closes with the ticket. All of them end when the target's host binding is no
/// longer `opened_binding`, the one the request was admitted on.
async fn watch_admitted_request(
    services: &Services,
    auth: &RequestAuthorization,
    close_rx: broadcast::Receiver<()>,
    target_id: TargetId,
    opened_binding: Option<String>,
) -> poem::Result<broadcast::Receiver<()>> {
    let RequestAuthorization::Session(session_auth) = auth else {
        return Ok(close_rx);
    };
    let user_id = session_auth.user_id();
    let forbidden = || poem::Error::from_status(StatusCode::FORBIDDEN);
    let could_not_check = |error: WarpgateError| {
        warn!(%error, %user_id, %target_id, "Could not re-check access to the target; refusing");
        forbidden()
    };

    let kind = match session_auth {
        SessionAuthorization::User { .. } => LiveStreamKind::RoleBased,
        SessionAuthorization::Ticket {
            ticket_id: None, ..
        } => LiveStreamKind::Public,
        SessionAuthorization::Ticket {
            ticket_id: Some(ticket_id),
            ..
        } => match Ticket::origin_by_id(&services.db, *ticket_id)
            .await
            .map_err(could_not_check)?
        {
            Some(TicketOrigin::RoleAccess) => LiveStreamKind::RoleBased,
            Some(_) => LiveStreamKind::BindingOnly,
            None => return Err(forbidden()),
        },
    };
    let close_rx =
        services
            .live_streams
            .watch(close_rx, user_id, target_id, kind, opened_binding.clone());

    if services.current_host_binding(target_id).await != Some(opened_binding) {
        return Err(forbidden());
    }
    let still_granted = match session_auth {
        SessionAuthorization::User { .. } => services
            .config_provider
            .authorize_target_by_id(user_id, target_id)
            .await
            .map_err(could_not_check)?,
        SessionAuthorization::Ticket {
            ticket_id: None, ..
        } => services.public_target_still_shared(target_id).await,
        SessionAuthorization::Ticket {
            ticket_id: Some(ticket_id),
            ..
        } => ticket_session_still_grants(&services.db, *ticket_id, user_id)
            .await
            .map_err(could_not_check)?,
    };
    if still_granted {
        Ok(close_rx)
    } else {
        Err(forbidden())
    }
}

/// `host`, a Host header value, without its port when the port is 80 or 443,
/// the default ports of HTTP and HTTPS. A client may send the default port
/// (`v.example:443`) and still mean the host a target is bound to without one
/// (`v.example`). `None` when there is no such port to drop. An IPv6 literal
/// keeps its brackets; a bare IPv6 address is not a Host header and is left
/// alone.
pub(crate) fn host_without_default_port(host: &str) -> Option<&str> {
    let (name, port) = host.rsplit_once(':')?;
    let bracketed = name.starts_with('[') && name.ends_with(']');
    (matches!(port, "80" | "443") && !name.is_empty() && (bracketed || !name.contains(':')))
        .then_some(name)
}

/// Whether a request whose Host header is `request_host` is for the host a
/// target is bound to, `bound`: the same value in any letter case, or the same
/// value once the request's default port is dropped
/// ([`host_without_default_port`]). Any other port must match exactly. (Two targets may not share a hostname at
/// any port: [`host_binding_conflict`].)
pub(crate) fn host_matches_binding(bound: &str, request_host: &str) -> bool {
    request_host.eq_ignore_ascii_case(bound)
        || host_without_default_port(request_host)
            .is_some_and(|host| host.eq_ignore_ascii_case(bound))
}

/// The target bound to the request's Host header, `host`: the target whose
/// `external_host` is exactly `host`, else, when `host` carries a default
/// port, the one bound to the host without it. An exact binding wins.
///
/// A binding the admin API would refuse today is an error, not served: one
/// on the control-plane host (here) or on a hostname another target shares
/// (in the config provider's lookup), see [`host_binding_conflict`].
pub(crate) async fn get_target_by_request_host(
    services: &Services,
    host: &str,
) -> Result<Option<Target>, WarpgateError> {
    let config_provider = &services.config_provider;
    let mut found = config_provider.get_target_by_hostname(host).await?;
    if found.is_none()
        && let Some(name) = host_without_default_port(host)
    {
        found = config_provider.get_target_by_hostname(name).await?;
    }
    let Some(target) = found else {
        return Ok(None);
    };
    refuse_control_plane_binding(services, &target).await?;
    Ok(Some(target))
}

/// Refuses a target bound to the control-plane host, at any port.
async fn refuse_control_plane_binding(
    services: &Services,
    target: &Target,
) -> Result<(), WarpgateError> {
    let Some(binding) = target.options.external_host() else {
        return Ok(());
    };
    let control_plane = services.config.lock().await.control_plane_host();
    match host_binding_conflict(binding, control_plane.as_deref(), []) {
        None => Ok(()),
        Some(conflict) => {
            warn!(target = %target.name, %conflict, "Refusing a target's host binding");
            Err(WarpgateError::InconsistentState(format!(
                "target {} is not served: {conflict}",
                target.name
            )))
        }
    }
}

/// The name of the target a signed-in browser's request is for. A host
/// bound to a target serves that target: the `warpgate-target` query
/// parameter is honoured there only when it names the same target, and any
/// other name is ignored. On a host with no binding, the query parameter
/// picks the target, else the one remembered in the session. Pure, so the
/// order can be tested without a config provider.
pub(crate) fn select_target_name(
    query: Option<&str>,
    host_target: Option<&str>,
    session_target: Option<String>,
) -> Option<String> {
    if let Some(host_target) = host_target {
        Some(host_target.to_owned())
    } else if let Some(query) = query {
        Some(query.to_owned())
    } else {
        session_target
    }
}

/// The host a target is bound to, if any. An empty `external_host` binds
/// nothing.
fn bound_host(target: &Target) -> Option<&str> {
    target
        .options
        .external_host()
        .filter(|host| !host.is_empty())
}

/// Whether `target` may be served on the request host.
///
/// A host-bound target relies on the same-origin policy for isolation. Its
/// content must not be served on another host, and its host must not serve
/// another target. `serve_unbound` says whether a target with no host of its
/// own may be served on this one: [`unbound_targets_served_on_host`].
fn target_served_on_host(target: &Target, request_host: Option<&str>, serve_unbound: bool) -> bool {
    match bound_host(target) {
        Some(bound) => request_host.is_some_and(|host| host_matches_binding(bound, host)),
        None => serve_unbound,
    }
}

/// `http.serve_unbound_http_targets`: whether a web target with no hostname
/// of its own is served at all.
async fn serve_unbound_http_targets(services: &Services) -> bool {
    services
        .config
        .lock()
        .await
        .store
        .http
        .serve_unbound_http_targets
}

/// Whether a web target with no hostname of its own may be served on a
/// request whose Host header is `request_host`: only when
/// `http.serve_unbound_http_targets` is on, and never on a hostname a web
/// target is bound to, at any port (a browser's cookies do not tell ports
/// apart) and whether or not that binding is refused, except a binding on
/// the control-plane host, which binds nothing there. Never on an app's name
/// either, bound or not ([`crate::app_names`]).
async fn unbound_targets_served_on_host(
    services: &Services,
    request_host: Option<&str>,
) -> Result<bool, WarpgateError> {
    if !serve_unbound_http_targets(services).await {
        return Ok(false);
    }
    let Some(host) = request_host else {
        return Ok(true);
    };
    if configured_app_name(services, host).await.is_some() {
        return Ok(false);
    }
    let control_plane = services.config.lock().await.control_plane_host();
    let targets = services.config_provider.list_targets().await?;
    // A binding on the control-plane host is refused, so it binds nothing
    // there: unbound targets are served on Warpgate's own host as before.
    let binding = targets.iter().find(|target| {
        target.options.external_host().is_some_and(|bound| {
            !bound.is_empty()
                && same_binding_hostname(bound, host)
                && !control_plane
                    .as_deref()
                    .is_some_and(|control_plane| same_binding_hostname(bound, control_plane))
        })
    });
    if let Some(target) = binding {
        debug!(
            target = %target.name,
            host,
            "Not serving targets with no hostname on a host a target is bound to"
        );
        return Ok(false);
    }
    Ok(true)
}

/// [`target_served_on_host`] for a ticket's target, which is resolved by id,
/// not by host. The request's host is resolved as any request on it is
/// ([`get_target_by_request_host`]): a bound target is served only if that
/// lookup finds it, so a binding the lookup refuses (on the control-plane
/// host, at any port, or on a hostname another target shares) is refused for
/// a ticket too, as an error; an unbound target is served only on a host no
/// target is bound to, so a host bound to one target serves no other.
pub(crate) async fn ticket_target_served_on_host(
    services: &Services,
    target: &Target,
    request_host: Option<&str>,
) -> Result<bool, WarpgateError> {
    let bound = bound_host(target).is_some();
    let serve_unbound = !bound && unbound_targets_served_on_host(services, request_host).await?;
    if !target_served_on_host(target, request_host, serve_unbound) {
        return Ok(false);
    }
    let (true, Some(host)) = (bound, request_host) else {
        return Ok(true);
    };
    let found = get_target_by_request_host(services, host).await?;
    Ok(found.is_some_and(|found| found.id == target.id))
}

/// The host binding of a ticket session's `target` when the request's host
/// (`request_host`, the Host header with its port) is that very target's host,
/// resolved as [`ticket_target_served_on_host`] does; `None` when the target
/// has no binding, when the host is another's, absent or refused, or on any
/// error. The session cookie check admits a ticket session on this host only.
pub(crate) async fn ticket_session_bound_host(
    services: &Services,
    target: &Target,
    request_host: Option<&str>,
) -> Option<String> {
    let binding = bound_host(target)?;
    match ticket_target_served_on_host(services, target, request_host).await {
        Ok(true) => Some(binding.to_owned()),
        _ => None,
    }
}

/// Whether `target` is bound to `request_host`. With
/// [`get_target_by_request_host`] this is how the management scope tells a
/// bound host, so it and the catchall agree on which hosts are bound.
pub(crate) fn bound_to_host(target: &Target, request_host: &str) -> bool {
    target_served_on_host(target, Some(request_host), false)
}

fn is_http_authorization(
    authorization: TargetAuthorization,
) -> Option<TargetAuthorization<TargetHTTPOptions>> {
    authorization.narrow().ok()
}

struct RequestTarget {
    authorization: TargetAuthorization<TargetHTTPOptions>,
    /// Whether later requests that name no target should get this one. False
    /// when something other than the user's choice fixes the target on every
    /// request (its bound domain, or a ticket): remembering it would make the
    /// main host proxy to it instead of showing the target list.
    remember: bool,
}

async fn get_target_for_request(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
) -> poem::Result<Option<RequestTarget>> {
    let config_provider = ctx.services().config_provider.as_ref();

    // A ticket is bound to one target row, and it was authorized against that row
    // when the session was established. Resolving by id keeps the request from
    // steering it elsewhere — via query param, host rebinding or session state —
    // and survives the target being renamed.
    if let RequestAuthorization::Session(SessionAuthorization::Ticket {
        user_id,
        username,
        target_id,
        ticket_id,
        ..
    }) = &ctx.auth
    {
        let Some(target) = config_provider.get_target_by_id(*target_id).await? else {
            return Ok(None);
        };

        if target.id != *target_id {
            return Err(WarpgateError::InconsistentState(
                "ticket session target does not match the ticket's target".into(),
            )
            .into());
        }

        // A target bound to a host is served only on that host, for a ticket
        // as for anyone else, and not at all if that binding is refused.
        let request_host = ctx.trusted_host_header(req);
        if !ticket_target_served_on_host(ctx.services(), &target, request_host.as_deref()).await? {
            debug!(target=%target.name, host=?request_host, "Ticket target refused on this host");
            return Ok(None);
        }

        return Ok(is_http_authorization(TargetAuthorization::new(
            AuthStateUserInfo {
                id: *user_id,
                username: username.clone(),
            },
            target,
            crate::common::PROTOCOL_NAME,
            *ticket_id,
        ))
        .map(|authorization| RequestTarget {
            authorization,
            remember: false,
        }));
    }

    let RequestAuthorization::Session(SessionAuthorization::User { .. }) = &ctx.auth else {
        return Ok(None);
    };

    let session = <&Session>::from_request_without_body(req).await?;
    let params: QueryParams = req.params()?;

    // Full Host header including `:port`: `get_target_by_request_host` matches
    // `external_host` with the port, dropping only a default one.
    let request_host = ctx.trusted_host_header(req);

    let host_based_target = if let Some(host) = request_host.as_deref() {
        let found = get_target_by_request_host(ctx.services(), host).await?;
        if found.is_some() {
            debug!(
                "Domain rebinding detected: host={} -> target={:?}",
                host,
                found.as_ref().map(|target| &target.name)
            );
        }
        found
    } else {
        None
    };

    if let (Some(query), Some(bound)) = (&params.warpgate_target, &host_based_target)
        && *query != bound.name
    {
        debug!(
            "Ignoring a warpgate-target naming another target on a host bound to target {}",
            bound.name
        );
    }
    let selected_target_name = select_target_name(
        params.warpgate_target.as_deref(),
        host_based_target
            .as_ref()
            .map(|target| target.name.as_str()),
        session.get_target_name(),
    );

    let domain_rebinding_configured = host_based_target.is_some();

    if let Some(target_name) = selected_target_name {
        let host_based_target = host_based_target.filter(|target| target.name == target_name);
        // Fixed by the host, not chosen by the user
        let remember = host_based_target.is_none();
        let target = if let Some(target) = host_based_target {
            Some(target)
        } else {
            config_provider
                .get_target_by_name(target_name.as_str())
                .await?
        };
        let serve_unbound = match &target {
            Some(target) if bound_host(target).is_none() => {
                unbound_targets_served_on_host(ctx.services(), request_host.as_deref()).await?
            }
            _ => false,
        };
        let target = target.filter(|target| {
            let served = target_served_on_host(target, request_host.as_deref(), serve_unbound);
            if !served {
                warn!(target=%target.name, host=?request_host, "Target refused on this host");
            }
            served
        });

        // Reached only for a `SessionAuthorization::User` (ticket sessions are
        // handled separately above), so the session is the prior-auth evidence.
        let Some(full) = ctx.auth.as_full_user() else {
            return Ok(None);
        };
        let identity = full.identity(crate::common::PROTOCOL_NAME);
        let origin = RequestOrigin {
            session_id: session.get_session_id(),
            client_ip: ctx.trusted_client_ip(req),
        };

        if let Some(target) = target
            && let Some(authorization) = ctx
                .services()
                .authorize_target(&identity, target, origin)
                .await?
            && let Some(authorization) = is_http_authorization(authorization)
        {
            return Ok(Some(RequestTarget {
                authorization,
                remember,
            }));
        }
    }

    if domain_rebinding_configured {
        debug!(
            "Domain rebinding was configured for this host but target was not selected. This may indicate the target doesn't exist or user is not authorized."
        );
    }

    Ok(None)
}

#[cfg(test)]
mod path_allowlist_tests {
    use poem::http::Method;

    use super::*;

    /// Outside the listed paths a request gets a plain 403, a method other than
    /// GET and HEAD a plain 405, and an upgrade is judged by `websocket_paths`.
    #[tokio::test]
    async fn only_listed_paths_and_methods_are_served() {
        let options: TargetHTTPOptions = serde_json::from_value(serde_json::json!({
            "url": "http://127.0.0.1",
            "path_allowlist": ["/client.js"],
            "websocket_paths": ["/ws"],
        }))
        .unwrap();
        let answer = |method: Method, uri: &'static str, is_upgrade| {
            let req = Request::builder().method(method).uri_str(uri).finish();
            allowlist_refusal(&options, &req, is_upgrade)
        };

        assert!(answer(Method::GET, "/client.js?v=1", false).is_none());
        assert!(answer(Method::GET, "/ws", true).is_none());

        for (method, uri, is_upgrade, status, body) in [
            (
                Method::GET,
                "/ws",
                false,
                StatusCode::FORBIDDEN,
                "This path is not served for this target.",
            ),
            (
                Method::GET,
                "/client.js",
                true,
                StatusCode::FORBIDDEN,
                "This path is not served for this target.",
            ),
            (
                Method::POST,
                "/client.js",
                false,
                StatusCode::METHOD_NOT_ALLOWED,
                "This method is not served for this target.",
            ),
        ] {
            let refused = answer(method, uri, is_upgrade).unwrap();
            assert_eq!(refused.status(), status);
            assert_eq!(refused.into_body().into_string().await.unwrap(), body);
        }
    }
}

#[cfg(test)]
mod target_selection_tests {
    //! The order `get_target_for_request` picks a target name in, and the
    //! hosts a target selected by name may be served on.

    use uuid::Uuid;
    use warpgate_common::{Target, TargetHTTPOptions, TargetId, TargetOptions, Tls};

    use super::{select_target_name, target_served_on_host};

    fn http_target(external_host: Option<&str>) -> Target {
        Target {
            id: TargetId(Uuid::nil()),
            name: "t".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Http(TargetHTTPOptions {
                url: "http://upstream:80".into(),
                tls: Tls::default(),
                headers: Default::default(),
                external_host: external_host.map(str::to_string),
                single_websocket: false,
                path_allowlist: None,
                websocket_paths: None,
                signed_statement: false,
                sign_out_return: None,
                public: false,
                unix_socket: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        }
    }

    /// The check a ticket's target and a target selected by name both pass
    /// through.
    #[test]
    fn a_target_row_is_served_on_its_own_host_only() {
        let bound = http_target(Some("t.example"));
        for serve_unbound in [false, true] {
            assert!(target_served_on_host(
                &bound,
                Some("t.example"),
                serve_unbound
            ));
            assert!(!target_served_on_host(
                &bound,
                Some("warpgate.example"),
                serve_unbound
            ));
        }
    }

    /// The host is compared in any letter case; an empty `external_host`
    /// binds nothing.
    #[test]
    fn a_binding_ignores_letter_case_and_an_empty_one_binds_nothing() {
        let bound = http_target(Some("t.example"));
        assert!(target_served_on_host(&bound, Some("T.Example"), false));
        assert!(target_served_on_host(&bound, Some("T.Example:443"), false));
        assert!(!target_served_on_host(&bound, None, true));
        for unbound in [http_target(None), http_target(Some(""))] {
            for host in [Some("warpgate.example"), None] {
                assert!(target_served_on_host(&unbound, host, true), "{host:?}");
                assert!(!target_served_on_host(&unbound, host, false), "{host:?}");
            }
        }
    }

    /// A target with no hostname of its own is not served unless
    /// `http.serve_unbound_http_targets` is on; then it is served on any host.
    #[test]
    fn a_target_with_no_hostname_is_served_only_when_switched_on() {
        for unbound in [http_target(None), http_target(Some(""))] {
            for host in [Some("warpgate.example"), Some("t.example"), None] {
                assert!(!target_served_on_host(&unbound, host, false), "{host:?}");
                assert!(target_served_on_host(&unbound, host, true), "{host:?}");
            }
        }
    }

    fn served_on_host(external_host: Option<&str>, request_host: Option<&str>) -> bool {
        target_served_on_host(&http_target(external_host), request_host, true)
    }

    /// Targets by name and `external_host`: `v` and `c` bound to their own
    /// hosts, `u` not bound to any.
    const TARGETS: &[(&str, Option<&str>)] = &[
        ("v", Some("v.example")),
        ("c", Some("c.example:8443")),
        ("u", None),
    ];

    /// What `get_target_for_request` serves for a request on `request_host`,
    /// over `TARGETS`: the host's own target if it has one, the selection,
    /// then whether the selected target may be served on that host.
    fn serve(query: Option<&str>, request_host: &str, session: Option<&str>) -> Option<String> {
        let host_target = TARGETS
            .iter()
            .find(|(_, host)| *host == Some(request_host))
            .map(|(name, _)| *name);
        let name = select_target_name(query, host_target, session.map(str::to_owned))?;
        let (_, external_host) = TARGETS.iter().find(|(n, _)| *n == name)?;
        served_on_host(*external_host, Some(request_host)).then_some(name)
    }

    #[test]
    fn a_bound_target_is_not_served_on_the_main_host() {
        assert_eq!(serve(Some("v"), "warpgate.example", None), None);
        assert_eq!(serve(None, "warpgate.example", Some("v")), None);
    }

    #[test]
    fn a_bound_target_is_not_served_on_another_targets_host() {
        assert_eq!(serve(Some("c"), "v.example", None), Some("v".into()));
        assert_eq!(serve(Some("c"), "x.example", None), None);
        assert_eq!(serve(None, "x.example", Some("c")), None);
    }

    #[test]
    fn a_bound_target_is_served_on_its_own_host() {
        assert_eq!(serve(Some("v"), "v.example", None), Some("v".into()));
        assert_eq!(serve(None, "v.example", None), Some("v".into()));
        assert_eq!(serve(None, "c.example:8443", Some("u")), Some("c".into()));
    }

    #[test]
    fn an_unbound_target_is_served_on_any_host() {
        assert_eq!(serve(Some("u"), "warpgate.example", None), Some("u".into()));
        assert_eq!(serve(None, "warpgate.example", Some("u")), Some("u".into()));
        assert_eq!(serve(Some("u"), "x.example", None), Some("u".into()));
    }

    #[test]
    fn the_host_must_match_the_binding_exactly() {
        // As `get_target_by_request_host` matches it: the full Host header,
        // port included (a default port is the one exception, below).
        assert!(served_on_host(
            Some("c.example:8443"),
            Some("c.example:8443")
        ));
        assert!(!served_on_host(Some("c.example:8443"), Some("c.example")));
        assert!(!served_on_host(Some("v.example"), Some("v.example:8443")));
        assert!(!served_on_host(Some("v.example"), None));
        assert!(served_on_host(None, None));
        // An empty `external_host` binds nothing.
        assert!(served_on_host(Some(""), Some("warpgate.example")));
    }

    #[test]
    fn a_default_port_in_the_host_header_still_matches_a_binding_without_one() {
        // A client may name the default port (an iOS app sends
        // `v.example:443`); it means the same host.
        assert!(served_on_host(Some("v.example"), Some("v.example:443")));
        assert!(served_on_host(Some("v.example"), Some("v.example:80")));
        // A binding that names the default port is still matched exactly, and
        // does not take requests without it.
        assert!(served_on_host(Some("v.example:443"), Some("v.example:443")));
        assert!(!served_on_host(Some("v.example:443"), Some("v.example")));
        // Only the port is dropped: another host is still another host.
        assert!(!served_on_host(Some("v.example"), Some("w.example:443")));
        assert!(!served_on_host(
            Some("v.example"),
            Some("v.example.evil:443")
        ));
    }

    #[test]
    fn only_a_default_port_is_dropped_from_the_host_header() {
        use super::host_without_default_port as strip;

        assert_eq!(strip("v.example:443"), Some("v.example"));
        assert_eq!(strip("v.example:80"), Some("v.example"));
        assert_eq!(strip("[::1]:443"), Some("[::1]"));
        assert_eq!(strip("v.example"), None);
        assert_eq!(strip("v.example:8443"), None);
        assert_eq!(strip("v.example:4430"), None);
        assert_eq!(strip("v.example:"), None);
        assert_eq!(strip(":443"), None);
        // A bare IPv6 address is not a Host header with a port.
        assert_eq!(strip("fe80::443"), None);
        assert_eq!(strip("[::1]"), None);
    }

    #[test]
    fn a_hostname_bound_target_is_not_switched_by_the_query_parameter() {
        assert_eq!(
            select_target_name(Some("b"), Some("a"), None),
            Some("a".into())
        );
        assert_eq!(
            select_target_name(Some("b"), Some("a"), Some("c".into())),
            Some("a".into())
        );
    }

    #[test]
    fn a_hostname_bound_target_honours_a_query_parameter_naming_it() {
        assert_eq!(
            select_target_name(Some("a"), Some("a"), None),
            Some("a".into())
        );
        assert_eq!(
            select_target_name(Some("a"), Some("a"), Some("c".into())),
            Some("a".into())
        );
    }

    #[test]
    fn an_unbound_host_takes_the_query_parameter() {
        assert_eq!(select_target_name(Some("b"), None, None), Some("b".into()));
        assert_eq!(
            select_target_name(Some("b"), None, Some("c".into())),
            Some("b".into())
        );
    }

    #[test]
    fn a_hostname_bound_target_wins_over_the_session() {
        assert_eq!(
            select_target_name(None, Some("a"), Some("c".into())),
            Some("a".into())
        );
    }

    #[test]
    fn an_unbound_host_falls_back_to_the_session() {
        assert_eq!(
            select_target_name(None, None, Some("c".into())),
            Some("c".into())
        );
        assert_eq!(select_target_name(None, None, None), None);
    }
}

#[cfg(test)]
mod host_binding_tests {
    //! Which hosts stored targets are served on, for tickets and by name.

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, DatabaseConnection};
    use uuid::Uuid;
    use warpgate_common::TargetId;
    use warpgate_core::ConfigProvider;
    use warpgate_db_entities::Target;
    use warpgate_db_entities::Target::TargetKind;

    use super::{
        ticket_session_bound_host, ticket_target_served_on_host, unbound_targets_served_on_host,
    };
    use crate::test_db::{memory_db, services};

    async fn stored_target(
        services: &warpgate_core::Services,
        db: &DatabaseConnection,
        name: &str,
        external_host: Option<&str>,
    ) -> warpgate_common::Target {
        let id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(id),
            name: Set(name.into()),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {"url": "http://h", "external_host": external_host}
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        services
            .config_provider
            .get_target_by_id(id)
            .await
            .unwrap()
            .unwrap()
    }

    /// A ticket's target is resolved by id, not by host, yet a binding the
    /// host lookup refuses is refused for it too: one on the control-plane
    /// host at any port, and one on a hostname another target shares.
    #[tokio::test]
    async fn a_ticket_target_with_a_refused_binding_is_not_served() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        services.config.lock().await.store.external_host = Some("warp.example.com".into());

        let own = stored_target(&services, &db, "own", Some("vm.example.com:3000")).await;
        assert!(
            ticket_target_served_on_host(&services, &own, Some("vm.example.com:3000"))
                .await
                .unwrap()
        );
        assert!(
            !ticket_target_served_on_host(&services, &own, Some("warp.example.com"))
                .await
                .unwrap()
        );

        let control_plane =
            stored_target(&services, &db, "cp", Some("WARP.example.com:8443")).await;
        assert!(
            ticket_target_served_on_host(&services, &control_plane, Some("WARP.example.com:8443"))
                .await
                .is_err()
        );

        let shared = stored_target(&services, &db, "a", Some("shared.example.com:3000")).await;
        stored_target(&services, &db, "b", Some("shared.example.com:8080")).await;
        assert!(
            ticket_target_served_on_host(&services, &shared, Some("shared.example.com:3000"))
                .await
                .is_err()
        );
    }

    /// The session cookie check admits a ticket session on the host bound to
    /// its own target and nowhere else.
    #[tokio::test]
    async fn a_ticket_session_is_admitted_only_on_its_own_targets_host() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        services.config.lock().await.store.external_host = Some("127.0.0.1".into());

        let a = stored_target(&services, &db, "a", Some("localhost:3000")).await;
        let b = stored_target(&services, &db, "b", Some("vm.example.com:3000")).await;
        let unbound = stored_target(&services, &db, "unbound", None).await;
        let on = async |target: &warpgate_common::Target, host: Option<&str>| {
            ticket_session_bound_host(&services, target, host).await
        };

        // A ticket for A on A's host.
        assert_eq!(
            on(&a, Some("localhost:3000")).await.as_deref(),
            Some("localhost:3000")
        );
        // A ticket for A on B's host, on the base host, on A's host at
        // another port, and with no host.
        assert_eq!(on(&a, Some("vm.example.com:3000")).await, None);
        assert_eq!(on(&a, Some("127.0.0.1:8888")).await, None);
        assert_eq!(on(&a, Some("localhost:3001")).await, None);
        assert_eq!(on(&a, None).await, None);
        // And the other way round.
        assert_eq!(on(&b, Some("localhost:3000")).await, None);
        // A ticket for a target with no binding has no host of its own.
        assert_eq!(on(&unbound, Some("localhost:3000")).await, None);
    }

    /// A second binding on the same hostname at another port makes the host
    /// refused for every ticket session on it, the first binding's too.
    #[tokio::test]
    async fn a_shared_hostname_admits_no_ticket_session() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        services.config.lock().await.store.external_host = Some("127.0.0.1".into());
        let a = stored_target(&services, &db, "a", Some("localhost:3000")).await;
        let b = stored_target(&services, &db, "b", Some("localhost:3001")).await;

        assert_eq!(
            ticket_session_bound_host(&services, &a, Some("localhost:3000")).await,
            None
        );
        assert_eq!(
            ticket_session_bound_host(&services, &b, Some("localhost:3001")).await,
            None
        );
    }

    /// A target with no hostname is never served on a hostname another
    /// target is bound to, at any port and whether or not that binding is
    /// refused, even with `http.serve_unbound_http_targets` on; elsewhere
    /// the switch decides.
    #[tokio::test]
    async fn an_unbound_ticket_target_is_not_served_on_a_bound_host() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        services.config.lock().await.store.external_host = Some("warp.example.com".into());
        stored_target(&services, &db, "own", Some("vm.example.com:3000")).await;
        stored_target(&services, &db, "a", Some("shared.example.com:3000")).await;
        stored_target(&services, &db, "b", Some("shared.example.com:8080")).await;
        let unbound = stored_target(&services, &db, "unbound", None).await;

        let served = async |host: Option<&str>| {
            ticket_target_served_on_host(&services, &unbound, host)
                .await
                .unwrap()
        };
        services
            .config
            .lock()
            .await
            .store
            .http
            .serve_unbound_http_targets = true;
        for host in [
            "vm.example.com:3000",
            "vm.example.com",
            "VM.example.com.:443",
            "shared.example.com:3000",
            "shared.example.com",
        ] {
            assert!(!served(Some(host)).await, "{host}");
        }
        for host in [Some("warp.example.com"), Some("free.example.com"), None] {
            assert!(served(host).await, "{host:?}");
        }
        services
            .config
            .lock()
            .await
            .store
            .http
            .serve_unbound_http_targets = false;
        for host in [Some("warp.example.com"), Some("free.example.com"), None] {
            assert!(!served(host).await, "{host:?}");
        }
    }

    /// A hostname serves one target whatever the port: with `vm.example.com`
    /// bound at :3000 and `app.example.com` bound without a port, a target
    /// bound to nothing is refused on the same hostname at another port, at
    /// a default port and with none, on the user path's `warpgate-target` as
    /// for a ticket; it is served elsewhere only while
    /// `http.serve_unbound_http_targets` is on.
    #[tokio::test]
    async fn an_unbound_target_is_not_served_on_a_bound_hostname_at_another_port() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        stored_target(&services, &db, "bound", Some("vm.example.com:3000")).await;
        stored_target(&services, &db, "app", Some("app.example.com")).await;
        services
            .config
            .lock()
            .await
            .store
            .http
            .serve_unbound_http_targets = true;

        for host in [
            "vm.example.com:4000",
            "vm.example.com",
            "VM.example.com.",
            "app.example.com:443",
        ] {
            assert!(
                !unbound_targets_served_on_host(&services, Some(host))
                    .await
                    .unwrap(),
                "user path on {host}"
            );
        }
        assert!(
            unbound_targets_served_on_host(&services, Some("other.example.com:4000"))
                .await
                .unwrap()
        );
        assert!(
            unbound_targets_served_on_host(&services, None)
                .await
                .unwrap()
        );
    }
}

#[cfg(test)]
mod request_target_tests {
    //! `get_target_for_request` for a signed-in browser: the target named by
    //! `?warpgate-target=` or held by the session, on the control-plane host,
    //! a host bound to a target, and a host bound to none.

    use poem::Request;
    use poem::session::Session;
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, DatabaseConnection};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{RoleId, TargetId, UserId, UserSessionId};
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
    use warpgate_core::recordings::test_support::log_events;
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::{Role, Target, TargetRoleAssignment, UserRoleAssignment};

    use super::get_target_for_request;
    use crate::common::SessionExt;
    use crate::test_db::{insert_user, memory_db, services, target_refusals};

    const CONTROL_PLANE: &str = "warp.example";
    const BOUND_HOST: &str = "vm1.warp.example";

    async fn target(db: &DatabaseConnection, role: RoleId, name: &str, host: Option<&str>) {
        let id = TargetId(Uuid::new_v4());
        let mut http = serde_json::json!({"url": "http://h"});
        if let Some(host) = host {
            http["external_host"] = host.into();
        }
        Target::ActiveModel {
            id: Set(id),
            name: Set(name.into()),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({ "http": http })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(id),
            role_id: Set(role),
        }
        .insert(db)
        .await
        .unwrap();
    }

    /// A user granted, by role, every target: `bound` (bound to
    /// [`BOUND_HOST`]), `open` (no hostname) and, when `leftover` is given,
    /// one bound to that host.
    async fn setup(db: &DatabaseConnection, leftover: Option<&str>) -> UserId {
        let user_id = UserId(Uuid::new_v4());
        insert_user(db, user_id, "user").await;
        let role_id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set("role".into()),
            description: Set(String::new()),
            is_default: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(Some(OffsetDateTime::now_utc())),
            expires_at: Set(None),
            revoked_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        target(db, role_id, "bound", Some(BOUND_HOST)).await;
        target(db, role_id, "open", None).await;
        if let Some(host) = leftover {
            target(db, role_id, "leftover", Some(host)).await;
        }
        user_id
    }

    /// The target served to a signed-in browser asking for `path` on `host`
    /// with the session holding `session_target`.
    async fn served(
        serve_unbound: bool,
        leftover: Option<&str>,
        host: &str,
        path: &str,
        session_target: Option<&str>,
    ) -> Option<String> {
        let db = memory_db().await;
        let user_id = setup(&db, leftover).await;
        let services = services(db).await;
        {
            let mut config = services.config.lock().await;
            config.store.external_host = Some(CONTROL_PLANE.into());
            config.store.http.serve_unbound_http_targets = serve_unbound;
        }
        let ctx = UnauthenticatedRequestContext::new(services)
            .await
            .to_authenticated(RequestAuthorization::Session(SessionAuthorization::User {
                user_id,
                username: "user".into(),
            }));
        let mut req = Request::builder()
            .uri(path.parse().unwrap())
            .header("host", host)
            .finish();
        let session = Session::default();
        if let Some(name) = session_target {
            session.set_target_name(name.into());
        }
        req.extensions_mut().insert(session);
        get_target_for_request(&req, &ctx)
            .await
            .unwrap()
            .map(|served| served.authorization.target().name.clone())
    }

    #[tokio::test]
    async fn the_target_served_for_a_name_or_a_session() {
        /// switch, host, path, session target, served
        type Case = (
            bool,
            &'static str,
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
        );
        let open = Some("open");
        let bound = Some("bound");
        #[rustfmt::skip]
        let cases: &[Case] = &[
            (true,  BOUND_HOST,    "/?warpgate-target=open",  None,  bound),
            (true,  BOUND_HOST,    "/",                       open,  bound),
            (true,  CONTROL_PLANE, "/?warpgate-target=open",  None,  open),
            (true,  CONTROL_PLANE, "/",                       open,  open),
            (false, CONTROL_PLANE, "/?warpgate-target=open",  None,  None),
            (false, CONTROL_PLANE, "/",                       open,  None),
            (true,  CONTROL_PLANE, "/?warpgate-target=bound", None,  None),
            (true,  CONTROL_PLANE, "/",                       bound, None),
            (true,  "other.example", "/?warpgate-target=open", None, open),
            (true,  "vm1.warp.example:8443", "/?warpgate-target=open", None, None),
        ];
        for &(switch, host, path, session, expected) in cases {
            assert_eq!(
                served(switch, None, host, path, session).await.as_deref(),
                expected,
                "switch {switch}, {host}{path}, session {session:?}"
            );
        }
    }

    /// The many requests of a page write one audit entry for a user and a
    /// refused target, whatever their session; an allowed target and an unknown name write none, and
    /// the answer is the same for a refused target and an unknown name.
    #[tokio::test]
    async fn a_refused_target_is_audited_once_for_a_user() {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let db = memory_db().await;
        let user_id = setup(&db, None).await;
        let others = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(others),
            name: Set("others".into()),
            description: Set(String::new()),
            is_default: Set(false),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        target(&db, others, "hidden", None).await;
        let id_of = async |name: &str| {
            Target::Entity::find()
                .filter(Target::Column::Name.eq(name))
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .id
        };
        let (hidden, open) = (id_of("hidden").await, id_of("open").await);
        let services = services(db.clone()).await;
        {
            let mut config = services.config.lock().await;
            config.store.external_host = Some(CONTROL_PLANE.into());
            config.store.http.serve_unbound_http_targets = true;
            config.store.http.client_ip_header = Some("x-real-ip".into());
        }
        let ctx = UnauthenticatedRequestContext::new(services)
            .await
            .to_authenticated(RequestAuthorization::Session(SessionAuthorization::User {
                user_id,
                username: "user".into(),
            }));
        let ask = async |name: &str, session_id: UserSessionId| {
            let mut req = Request::builder()
                .uri(format!("/?warpgate-target={name}").parse().unwrap())
                .header("host", CONTROL_PLANE)
                .header("x-real-ip", "203.0.113.5")
                .finish();
            let session = Session::default();
            session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
            req.extensions_mut().insert(session);
            get_target_for_request(&req, &ctx).await.unwrap().is_some()
        };

        let first = UserSessionId(Uuid::new_v4());
        let unknown = format!("unknown-{}", Uuid::new_v4());
        assert!(ask("open", first).await);
        assert!(!ask(&unknown, first).await);
        for _ in 0..3 {
            assert!(!ask("hidden", first).await);
        }
        assert!(target_refusals(open).is_empty());
        let refused = target_refusals(hidden);
        assert_eq!(refused.len(), 1, "{refused:?}");
        for (field, value) in [
            ("session_id", first.to_string()),
            ("client_ip", "203.0.113.5".to_owned()),
            ("user_id", user_id.to_string()),
            ("username", "user".to_owned()),
            ("target_name", "hidden".to_owned()),
            ("protocol", "HTTP".to_owned()),
        ] {
            assert_eq!(refused[0].get(field), Some(&value), "{field}");
        }
        assert!(
            !log_events()
                .lock()
                .unwrap()
                .iter()
                .any(|values| values.get("target_name") == Some(&unknown))
        );

        assert!(!ask("hidden", UserSessionId(Uuid::new_v4())).await);
        assert_eq!(target_refusals(hidden).len(), 1);
    }

    /// As shipped (`http.serve_unbound_http_targets` never set), a target
    /// with no hostname is served nowhere: not on Warpgate's own host,
    /// where its user API and admin API answer, nor on any other, whether
    /// it is asked for by name, held by the session or opened with a ticket,
    /// and whether or not Warpgate's own host is configured. With the
    /// setting on, the same requests are served on Warpgate's own host.
    #[tokio::test]
    async fn a_target_with_no_hostname_is_served_nowhere_as_shipped() {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        for control_plane in [Some(CONTROL_PLANE), None] {
            let db = memory_db().await;
            let user_id = setup(&db, None).await;
            let open_id = Target::Entity::find()
                .filter(Target::Column::Name.eq("open"))
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .id;
            let services = services(db).await;
            {
                let mut config = services.config.lock().await;
                config.store.external_host = control_plane.map(Into::into);
                assert!(!config.store.http.serve_unbound_http_targets);
            }
            let unauthenticated = UnauthenticatedRequestContext::new(services.clone()).await;
            let user = SessionAuthorization::User {
                user_id,
                username: "user".into(),
            };
            let ticket = SessionAuthorization::Ticket {
                user_id,
                username: "user".into(),
                target_id: open_id,
                ticket_id: Some(Uuid::new_v4()),
            };
            let served = async |auth: &SessionAuthorization,
                                host: Option<&str>,
                                path: &str,
                                session_target: Option<&str>| {
                let ctx =
                    unauthenticated.to_authenticated(RequestAuthorization::Session(auth.clone()));
                let mut req = Request::builder().uri(path.parse().unwrap());
                if let Some(host) = host {
                    req = req.header("host", host);
                }
                let mut req = req.finish();
                let session = Session::default();
                if let Some(name) = session_target {
                    session.set_target_name(name.into());
                }
                req.extensions_mut().insert(session);
                get_target_for_request(&req, &ctx)
                    .await
                    .unwrap()
                    .map(|served| served.authorization.target().name.clone())
            };
            let hosts = [
                Some(CONTROL_PLANE),
                Some("warp.example:8443"),
                Some("WARP.example"),
                Some("other.example"),
                Some("127.0.0.1:8888"),
                None,
            ];
            let asks = [
                ("/?warpgate-target=open", None),
                ("/", Some("open")),
                ("/?warpgate-target=open", Some("open")),
            ];
            for host in hosts {
                for (path, session_target) in asks {
                    for auth in [&user, &ticket] {
                        assert_eq!(
                            served(auth, host, path, session_target).await,
                            None,
                            "control plane {control_plane:?}, {host:?}{path}, session {session_target:?}, {auth:?}"
                        );
                    }
                }
            }

            // The same requests find the target once the setting is on, so
            // the refusals above are the setting's.
            services
                .config
                .lock()
                .await
                .store
                .http
                .serve_unbound_http_targets = true;
            for (path, session_target) in asks {
                for auth in [&user, &ticket] {
                    assert_eq!(
                        served(auth, Some(CONTROL_PLANE), path, session_target)
                            .await
                            .as_deref(),
                        Some("open"),
                        "{path}, session {session_target:?}, {auth:?}"
                    );
                }
            }
        }
    }

    /// A leftover target bound to the control-plane host (refused, at any
    /// port) does not stop unbound targets being served there; on another
    /// host its binding still does.
    #[tokio::test]
    async fn a_target_bound_to_the_control_plane_host_does_not_turn_unbound_targets_off() {
        let path = "/?warpgate-target=open";
        let leftover = Some("warp.example:8443");
        assert_eq!(
            served(true, leftover, CONTROL_PLANE, path, None)
                .await
                .as_deref(),
            Some("open")
        );
        assert_eq!(
            served(
                true,
                Some("vm2.warp.example:8443"),
                "vm2.warp.example",
                path,
                None
            )
            .await,
            None
        );
    }
}

#[cfg(test)]
mod live_stream_tests {
    //! A proxied request is registered for revocation before its access is
    //! checked again, and refused if that check fails or errors.

    use std::time::Duration;

    use sea_orm::{ActiveModelTrait, ConnectionTrait, DatabaseConnection, Set};
    use uuid::Uuid;
    use warpgate_common::{RoleId, UserId};
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::{Role, TargetRoleAssignment, UserRoleAssignment};

    use super::*;
    use crate::test_db::{insert_user, memory_db, services};

    fn signed_in(user_id: UserId) -> RequestAuthorization {
        RequestAuthorization::Session(SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        })
    }

    fn by_ticket(
        user_id: UserId,
        target_id: TargetId,
        ticket_id: Option<Uuid>,
    ) -> RequestAuthorization {
        RequestAuthorization::Session(SessionAuthorization::Ticket {
            user_id,
            username: "alice".into(),
            target_id,
            ticket_id,
        })
    }

    /// The host every target here is bound to.
    const HOST: &str = "vm1.warp.example";

    async fn insert_target(db: &DatabaseConnection, public: bool) -> TargetId {
        let id = TargetId(Uuid::new_v4());
        warpgate_db_entities::Target::ActiveModel {
            id: Set(id),
            name: Set(format!("target-{id}")),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {"url": "http://h", "external_host": HOST, "public": public}
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    /// Watches a request admitted on [`HOST`]. The browser session it runs on
    /// never closes.
    async fn watch(
        services: &Services,
        auth: &RequestAuthorization,
        target_id: TargetId,
    ) -> poem::Result<broadcast::Receiver<()>> {
        watch_from(services, auth, target_id, Some(HOST)).await
    }

    async fn watch_from(
        services: &Services,
        auth: &RequestAuthorization,
        target_id: TargetId,
        opened_binding: Option<&str>,
    ) -> poem::Result<broadcast::Receiver<()>> {
        let (browser_session, close_rx) = broadcast::channel(1);
        std::mem::forget(browser_session);
        let opened_binding = opened_binding.map(str::to_owned);
        watch_admitted_request(services, auth, close_rx, target_id, opened_binding).await
    }

    async fn ends(rx: &mut broadcast::Receiver<()>) -> bool {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .is_ok_and(|closed| closed.is_ok())
    }

    /// A user with a role that grants a target.
    async fn role_grant(db: &DatabaseConnection) -> (UserId, TargetId) {
        let user_id = UserId(Uuid::new_v4());
        insert_user(db, user_id, "alice").await;
        let role_id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set("role".into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        let target_id = insert_target(db, false).await;
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        }
        .insert(db)
        .await
        .unwrap();
        UserRoleAssignment::Entity::idempotent_grant(db, user_id, role_id, None)
            .await
            .unwrap();
        (user_id, target_id)
    }

    async fn insert_ticket(
        db: &DatabaseConnection,
        (user_id, target_id): (UserId, TargetId),
        origin: TicketOrigin,
    ) -> Uuid {
        let ticket_id = Uuid::new_v4();
        Ticket::ActiveModel {
            id: Set(ticket_id),
            secret_hash: Set(format!("hash-{ticket_id}")),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            uses_left: Set(None),
            origin: Set(origin),
            expiry: Set(None),
            created: Set(time::OffsetDateTime::now_utc()),
        }
        .insert(db)
        .await
        .unwrap();
        ticket_id
    }

    /// The registration ends when its last receiver is dropped, on another
    /// task.
    async fn deregistered(services: &Services) -> bool {
        for _ in 0..50 {
            if services.live_streams.in_use().is_empty() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Access was revoked between the first check and the registration, which
    /// no notification can find: the second check refuses the request.
    #[tokio::test]
    async fn access_gone_by_registration_refuses_the_request() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let target_id = insert_target(&db, false).await;

        let refused = watch(&services, &signed_in(UserId(Uuid::new_v4())), target_id)
            .await
            .unwrap_err();

        assert_eq!(refused.status(), poem::http::StatusCode::FORBIDDEN);
        assert!(deregistered(&services).await);
    }

    #[tokio::test]
    async fn a_failing_access_check_refuses_the_request() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let target_id = insert_target(&db, false).await;
        db.execute_unprepared("DROP TABLE target_roles")
            .await
            .unwrap();

        let refused = watch(&services, &signed_in(UserId(Uuid::new_v4())), target_id)
            .await
            .unwrap_err();

        assert_eq!(refused.status(), poem::http::StatusCode::FORBIDDEN);
    }

    /// The control: a granted request runs, registered, until its role goes.
    #[tokio::test]
    async fn a_granted_request_runs_until_its_role_is_revoked() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let (user_id, target_id) = role_grant(&db).await;

        let mut close_rx = watch(&services, &signed_in(user_id), target_id)
            .await
            .unwrap();
        services.reauthorize_live_streams().await;
        assert!(close_rx.try_recv().is_err());

        db.execute_unprepared("DELETE FROM user_roles")
            .await
            .unwrap();
        services.reauthorize_live_streams().await;
        assert!(
            tokio::time::timeout(Duration::from_secs(5), close_rx.recv())
                .await
                .is_ok()
        );
    }

    /// A request admitted by a ticket auto-approved on role access ends with
    /// the role; an admin-issued ticket's request stays.
    #[tokio::test]
    async fn a_role_access_ticket_request_ends_when_the_role_is_revoked() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let grant = role_grant(&db).await;
        let (user_id, target_id) = grant;
        let mut watched = Vec::new();
        for origin in [TicketOrigin::RoleAccess, TicketOrigin::AdminIssued] {
            let ticket_id = insert_ticket(&db, grant, origin).await;
            watched.push(
                watch(
                    &services,
                    &by_ticket(user_id, target_id, Some(ticket_id)),
                    target_id,
                )
                .await
                .unwrap(),
            );
        }
        let [mut role_access, mut admin_issued] = <[_; 2]>::try_from(watched).unwrap();
        services.reauthorize_live_streams().await;
        assert!(role_access.try_recv().is_err());

        db.execute_unprepared("DELETE FROM user_roles")
            .await
            .unwrap();
        services.reauthorize_live_streams().await;
        assert!(
            tokio::time::timeout(Duration::from_secs(5), role_access.recv())
                .await
                .is_ok_and(|closed| closed.is_ok())
        );
        assert!(admin_issued.try_recv().is_err());
    }

    /// A ticket that is gone, that was never recorded, or whose role access
    /// went before the request was registered refuses the request.
    #[tokio::test]
    async fn a_ticket_that_no_longer_grants_refuses_the_request() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let grant = role_grant(&db).await;
        let (user_id, target_id) = grant;
        let without_role = insert_ticket(&db, grant, TicketOrigin::RoleAccess).await;
        db.execute_unprepared("DELETE FROM user_roles")
            .await
            .unwrap();
        for ticket_id in [Some(Uuid::new_v4()), None, Some(without_role)] {
            let refused = watch(
                &services,
                &by_ticket(user_id, target_id, ticket_id),
                target_id,
            )
            .await
            .unwrap_err();
            assert_eq!(refused.status(), poem::http::StatusCode::FORBIDDEN);
        }
        assert!(deregistered(&services).await);
    }

    /// What the public bypass admitted is watched as public, whoever the
    /// visitor is and whatever their roles: turning `public` off ends it, and
    /// ends no request a role admitted.
    #[tokio::test]
    async fn a_ticket_session_without_a_ticket_id_is_watched_as_public() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let target_id = insert_target(&db, true).await;
        let alice = UserId(Uuid::new_v4());
        let mut watched = Vec::new();
        for user_id in [UserId(Uuid::nil()), alice] {
            watched.push(
                watch(&services, &by_ticket(user_id, target_id, None), target_id)
                    .await
                    .unwrap(),
            );
            assert!(services.live_streams.in_use().contains(&(
                user_id,
                target_id,
                LiveStreamKind::Public,
                Some(HOST.into()),
            )));
        }
        services.reauthorize_live_streams().await;
        for rx in &mut watched {
            assert!(rx.try_recv().is_err());
        }

        db.execute_unprepared("UPDATE targets SET options = replace(options, 'true', 'false')")
            .await
            .unwrap();
        services.reauthorize_live_streams().await;
        for rx in &mut watched {
            assert!(ends(rx).await);
        }
    }

    /// `public` was turned off, or approval required, between the bypass and
    /// the registration.
    #[tokio::test]
    async fn a_public_registration_is_refused_when_the_target_is_not_public() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let anonymous = |target_id| by_ticket(UserId(Uuid::nil()), target_id, None);
        let off = insert_target(&db, false).await;
        let refused = watch(&services, &anonymous(off), off).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);

        let approval = insert_target(&db, true).await;
        db.execute_unprepared("UPDATE targets SET require_approval = 1")
            .await
            .unwrap();
        let refused = watch(&services, &anonymous(approval), approval)
            .await
            .unwrap_err();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert!(deregistered(&services).await);
    }

    #[tokio::test]
    async fn a_public_registration_is_refused_when_the_target_is_gone() {
        let services = services(memory_db().await).await;
        let gone = TargetId(Uuid::new_v4());
        let auth = by_ticket(UserId(Uuid::nil()), gone, None);

        let refused = watch(&services, &auth, gone).await.unwrap_err();

        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert!(deregistered(&services).await);
    }

    #[tokio::test]
    async fn a_failing_public_check_refuses_the_request() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let target_id = insert_target(&db, true).await;
        db.execute_unprepared("DROP TABLE targets").await.unwrap();
        let auth = by_ticket(UserId(Uuid::nil()), target_id, None);

        let refused = watch(&services, &auth, target_id).await.unwrap_err();

        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert!(deregistered(&services).await);
    }

    /// Whatever admitted it, a request admitted on a host the target is no
    /// longer bound to is refused, though the rule itself still holds.
    #[tokio::test]
    async fn a_registration_against_a_changed_host_binding_is_refused() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let grant = role_grant(&db).await;
        let (user_id, granted) = grant;
        let ticket_id = insert_ticket(&db, grant, TicketOrigin::AdminIssued).await;
        let public = insert_target(&db, true).await;
        for (auth, target_id) in [
            (signed_in(user_id), granted),
            (by_ticket(user_id, granted, Some(ticket_id)), granted),
            (by_ticket(UserId(Uuid::nil()), public, None), public),
        ] {
            drop(watch(&services, &auth, target_id).await.unwrap());
            assert!(deregistered(&services).await, "{auth:?}");

            for old in [Some("old.example"), None] {
                let refused = watch_from(&services, &auth, target_id, old)
                    .await
                    .unwrap_err();
                assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{auth:?}");
            }
            assert!(deregistered(&services).await, "{auth:?}");
        }
    }

    /// An admin-issued ticket's request is held to the host binding alone.
    #[tokio::test]
    async fn a_real_ticket_session_is_watched_for_its_host_binding() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let grant = role_grant(&db).await;
        let (user_id, target_id) = grant;
        let ticket_id = insert_ticket(&db, grant, TicketOrigin::AdminIssued).await;
        let auth = by_ticket(user_id, target_id, Some(ticket_id));

        let mut watched = watch(&services, &auth, target_id).await.unwrap();

        assert_eq!(
            services.live_streams.in_use(),
            std::collections::HashSet::from([(
                user_id,
                target_id,
                LiveStreamKind::BindingOnly,
                Some(HOST.into()),
            )])
        );
        db.execute_unprepared("UPDATE targets SET options = replace(options, 'vm1.', 'vm2.')")
            .await
            .unwrap();
        services.reauthorize_live_streams().await;
        assert!(ends(&mut watched).await);
    }

    /// A signed-in user is watched by role: a public target does not stand in
    /// for the role they lack.
    #[tokio::test]
    async fn a_user_session_is_watched_by_role() {
        let db = memory_db().await;
        let services = services(db.clone()).await;
        let target_id = insert_target(&db, true).await;

        let refused = watch(&services, &signed_in(UserId(Uuid::new_v4())), target_id)
            .await
            .unwrap_err();

        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert!(deregistered(&services).await);
    }
}

#[cfg(test)]
mod renamed_user_tests {
    use poem::test::TestClient;
    use poem::{EndpointExt, Route, get};
    use uuid::Uuid;
    use warpgate_common::UserId;

    use super::*;
    use crate::session_storage::SharedSessionStorage;
    use crate::test_db::{
        browser_session_stored, insert_bound_target, insert_user, memory_db, services,
    };

    const USER: UserId = UserId(Uuid::from_u128(1));
    const HOST: &str = "vm.example.com";

    fn ticket_auth(target_id: TargetId) -> SessionAuthorization {
        SessionAuthorization::Ticket {
            user_id: USER,
            username: "alice".into(),
            target_id,
            ticket_id: Some(Uuid::from_u128(5)),
        }
    }

    /// Stands in for `TicketMiddleware` spending a query ticket.
    #[handler]
    fn spend_ticket(session: &Session, target_id: Data<&TargetId>) -> &'static str {
        session.set_auth(ticket_auth(*target_id.0));
        "ok"
    }

    /// A browser session that holds a user's old name is refused and dropped,
    /// so the browser can start over instead of being refused for good.
    #[tokio::test]
    async fn a_ticket_session_with_the_old_name_is_dropped() {
        let db = memory_db().await;
        insert_user(&db, USER, "alice2").await;
        let target_id = insert_bound_target(&db, HOST).await;
        let ctx = UnauthenticatedRequestContext::new(services(db.clone()).await).await;
        let authenticated =
            ctx.to_authenticated(RequestAuthorization::Session(ticket_auth(target_id)));
        let app = Route::new()
            .at("/spend", get(spend_ticket))
            .at("/page", catchall_endpoint.data(authenticated))
            .around(warpgate_common_http::errors::render_errors)
            .data(SessionStore::new())
            .data(HttpClientCache::new(std::time::Duration::MAX))
            .data(ctx)
            .data(target_id)
            .with(poem::session::ServerSession::new(
                crate::common::session_cookie_config(),
                SharedSessionStorage::new(db.clone()),
            ))
            .map_to_response();
        let cli = TestClient::new(app);

        let resp = cli.get("/spend").header("host", HOST).send().await;
        resp.assert_status_is_ok();
        let cookie = resp
            .0
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .expect("a session cookie")
            .to_owned();
        assert!(browser_session_stored(&db, &cookie).await);

        let resp = cli
            .get("/page")
            .header("host", HOST)
            .header("cookie", &cookie)
            .send()
            .await;
        resp.assert_status(poem::http::StatusCode::UNAUTHORIZED);
        assert!(!browser_session_stored(&db, &cookie).await);
    }
}
