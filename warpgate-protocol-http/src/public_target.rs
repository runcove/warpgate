//! Public web targets: a target with `public` on is served on its own host
//! without a sign-in.
//!
//! [`admit`] runs in [`crate::common::page_auth`], before the sign-in gate, for
//! every proxied request. The decision is taken from the target as stored at
//! that moment, so turning `public` off counts from the next request, and a
//! lookup that fails refuses the request.
//!
//! An admitted request reaches the catchall with a ticket-shaped
//! authorization for that one target, which skips the role check. It names the
//! visitor only when Warpgate checked who they are for this very target: a
//! session handed off for it, or a ticket for it. Anyone else is served as
//! `<public>`, on a session that is never stored.

use poem::http::StatusCode;
use poem::session::Session;
use poem::web::{Data, FromRequest};
use poem::{Request, Result};
use uuid::Uuid;
use warpgate_common::{Target, TargetId, UserId};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization, X_WARPGATE_TOKEN,
};
use warpgate_core::live_streams::host_binding;
use warpgate_core::target_shared_publicly;

use crate::common::{AUTH_SESSION_KEY, SessionExt};
use crate::middleware::ticket::TemporaryTicketSession;
use crate::middleware::{target_bound_to_host, warpgate_surface_path};
use crate::proxy::session_request_auth;

/// The username an anonymous request to a public target is served under. No
/// user may be created with it (`warpgate-admin`, `RESERVED_USERNAME`).
const PUBLIC_USERNAME: &str = "<public>";

/// What the public bypass does with a proxied request.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// Served without a sign-in or a role.
    Bypass,
    /// An API, admin or cluster token: tokens are not for proxied traffic.
    Reject401,
    /// Not a public target: the ordinary sign-in decides.
    NotApplicable,
}

/// `target` is the web target bound to the request's host, `auth` what the
/// request was authorized as. A target that requires approval is not public
/// ([`target_shared_publicly`], also the rule that ends a live request):
/// otherwise anonymous visitors would raise approval requests, and one
/// approval would let every one of them in.
fn decide_public_target_access(
    target: Option<&Target>,
    auth: Option<&RequestAuthorization>,
) -> Decision {
    if !target.is_some_and(target_shared_publicly) {
        return Decision::NotApplicable;
    }
    match auth {
        None | Some(RequestAuthorization::Session(_)) => Decision::Bypass,
        Some(
            RequestAuthorization::AdminToken
            | RequestAuthorization::UserToken { .. }
            | RequestAuthorization::ClusterPeer,
        ) => Decision::Reject401,
    }
}

/// The identity an anonymous request to a public target is served under. No
/// credential produces the nil user id, so the audit log shows the bypass and
/// never a real user.
pub(crate) fn public_session_authorization(target_id: TargetId) -> SessionAuthorization {
    SessionAuthorization::Ticket {
        user_id: UserId(Uuid::nil()),
        username: PUBLIC_USERNAME.into(),
        target_id,
        ticket_id: None,
    }
}

/// Whether `auth` names no one: the target must not be told of a user. Decided
/// on the nil user id alone, as a user from before the name was reserved may
/// be called `<public>`.
pub(crate) const fn is_public_session_authorization(auth: &SessionAuthorization) -> bool {
    auth.user_id().0.is_nil()
}

/// Moves the request onto a session that is never stored, as `TicketMiddleware`
/// does for a ticket in a header: the visitor's own session and cookie stay as
/// they are, and nothing about the bypass outlives the request. The
/// `SessionStore` serves every anonymous request for a target from one user
/// session per node.
///
/// The authorization is written without the sign-in time `set_auth` stamps:
/// an anonymous visit signs no one in, so it has no session lifetime and a
/// WebSocket or stream it opens is not cut when one would end.
fn onto_throwaway_public_session(req: &mut Request, target_id: TargetId) -> SessionAuthorization {
    let auth = public_session_authorization(target_id);
    let throwaway = Session::default();
    throwaway.set(AUTH_SESSION_KEY, auth.clone());
    req.extensions_mut().insert(throwaway);
    req.set_data(TemporaryTicketSession);
    auth
}

/// The authorization of a visitor who may be named to the public `target`, or
/// `None` for one who is served as `<public>`.
///
/// `accepted` is what `inject_request_authorization` accepted for this request.
/// Only two of those name someone: a session handed off for this target on this
/// host, and a ticket for this target. A control-plane sign-in and a ticket for
/// another target do not. The proxy names the user the request's session holds,
/// so the session must also hold what was accepted.
fn named_visitor(
    req: &Request,
    target: &Target,
    accepted: Option<&RequestAuthorization>,
) -> Option<SessionAuthorization> {
    let Some(RequestAuthorization::Session(accepted)) = accepted else {
        return None;
    };
    let session = req.extensions().get::<Session>()?;
    match (accepted, session_request_auth(session)?) {
        (
            SessionAuthorization::User { user_id, username },
            SessionAuthorization::User {
                user_id: held_id,
                username: held_name,
            },
        ) if *user_id == held_id && *username == held_name => {
            let bound = session.get_bound_auth()?;
            let binding = host_binding(&target.options)?;
            let handed_off_here = bound.user_id == *user_id
                && bound.counts_on(
                    Some((target.id, binding.as_str())),
                    req.method(),
                    req.uri().path(),
                );
            handed_off_here.then(|| SessionAuthorization::Ticket {
                user_id: *user_id,
                username: username.clone(),
                target_id: target.id,
                ticket_id: None,
            })
        }
        (
            SessionAuthorization::Ticket {
                user_id,
                target_id,
                ticket_id: ticket_id @ Some(_),
                ..
            },
            SessionAuthorization::Ticket {
                user_id: held_user,
                target_id: held_target,
                ticket_id: held_ticket,
                ..
            },
        ) if *target_id == target.id
            && !is_public_session_authorization(accepted)
            && (*user_id, *target_id, *ticket_id) == (held_user, held_target, held_ticket) =>
        {
            Some(accepted.clone())
        }
        _ => None,
    }
}

/// Puts a request the bypass serves on the session, and under the
/// authorization, it is served with. A request that would be served as
/// `<public>` but presents a token is refused with 401, whether or not the
/// token was accepted: a token is never answered with the anonymous page.
fn onto_public_target_session(
    mut req: Request,
    target: &Target,
    accepted: Option<&RequestAuthorization>,
) -> Result<(Request, SessionAuthorization)> {
    if let Some(auth) = named_visitor(&req, target, accepted) {
        return Ok((req, auth));
    }
    if req.headers().contains_key(&X_WARPGATE_TOKEN) {
        return Err(token_refusal());
    }
    let auth = onto_throwaway_public_session(&mut req, target.id);
    Ok((req, auth))
}

fn token_refusal() -> poem::Error {
    poem::Error::from_string(
        "API tokens are not valid for public-target proxy access",
        StatusCode::UNAUTHORIZED,
    )
}

/// Lets a request on a public target's own host past the sign-in: gives the
/// context to call the catchall with, and the request to call it with. No
/// context means the bypass does not apply: the request is as it came, for the
/// ordinary sign-in.
///
/// Warpgate's own paths never pass here. They are routed ahead of the
/// catchall; this keeps the guarantee independent of the routing order.
pub(crate) async fn admit(req: Request) -> Result<(Request, Option<AuthenticatedRequestContext>)> {
    if warpgate_surface_path(req.uri().path()).is_some() {
        return Ok((req, None));
    }
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
        .await?
        .clone();
    let Some(host) = ctx.trusted_host_header(&req) else {
        return Ok((req, None));
    };
    let target = target_bound_to_host(&ctx, &req, &host).await?;
    let accepted = req
        .data::<AuthenticatedRequestContext>()
        .map(|ctx| ctx.auth.clone());
    match (
        decide_public_target_access(target.as_ref(), accepted.as_ref()),
        target,
    ) {
        (Decision::Bypass, Some(target)) => {
            let (req, auth) = onto_public_target_session(req, &target, accepted.as_ref())?;
            let ctx = ctx.to_authenticated(RequestAuthorization::Session(auth));
            Ok((req, Some(ctx)))
        }
        (Decision::Reject401, _) => Err(token_refusal()),
        (Decision::Bypass | Decision::NotApplicable, _) => Ok((req, None)),
    }
}

#[cfg(test)]
mod tests;
